import asyncio
import json
import os
import re
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import datetime, timedelta
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from providers import run_threat_check

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DB_PATH = BASE_DIR / "history.db"
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_recheck_hours() -> int:
    raw = os.getenv("RECHECK_INTERVAL_HOURS", "24").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 24


RECHECK_HOURS = _parse_recheck_hours()
RECHECK_BATCH_LIMIT = 10
RECHECK_DELAY_SECONDS = 16

bg_tasks: set[asyncio.Task] = set()
scheduler_state: dict = {
    "running": False,
    "last_cycle": None,
    "next_run": None,
    "last_summary": "Waiting for scheduled run",
    "interval_hours": RECHECK_HOURS,
}


def init_db() -> None:
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                overall_status TEXT NOT NULL,
                score INTEGER NOT NULL,
                note TEXT,
                findings_json TEXT NOT NULL,
                geo_ip TEXT,
                country_code TEXT,
                city TEXT,
                region TEXT,
                org TEXT,
                open_ports_json TEXT NOT NULL DEFAULT '[]',
                vulns_json TEXT NOT NULL DEFAULT '[]',
                ports_status TEXT NOT NULL DEFAULT 'N/A',
                checked_at TEXT NOT NULL,
                checked_date TEXT NOT NULL
            )
            """
        )
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(checks)").fetchall()
        }
        if "open_ports_json" not in existing_cols:
            conn.execute(
                "ALTER TABLE checks ADD COLUMN open_ports_json TEXT NOT NULL DEFAULT '[]'"
            )
        if "vulns_json" not in existing_cols:
            conn.execute(
                "ALTER TABLE checks ADD COLUMN vulns_json TEXT NOT NULL DEFAULT '[]'"
            )
        if "ports_status" not in existing_cols:
            conn.execute(
                "ALTER TABLE checks ADD COLUMN ports_status TEXT NOT NULL DEFAULT 'N/A'"
            )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_checks_date ON checks(checked_date)"
        )


def save_check(report: dict) -> int:
    geo = report.get("geo") or {}
    ports_info = report.get("ports_info") or {}
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        cursor = conn.execute(
            """
            INSERT INTO checks (
                indicator, ioc_type, overall_status, score, note,
                findings_json, geo_ip, country_code, city, region, org,
                open_ports_json, vulns_json, ports_status,
                checked_at, checked_date
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report["value"],
                report["type"],
                report["overall_status"],
                int(report["score"]),
                report.get("note"),
                json.dumps(report["findings"]),
                geo.get("ip"),
                geo.get("country_code"),
                geo.get("city"),
                geo.get("region"),
                geo.get("org"),
                json.dumps(ports_info.get("ports") or []),
                json.dumps(ports_info.get("vulns") or []),
                ports_info.get("status") or "N/A",
                report["checked_at"],
                report["checked_date"],
            ),
        )
        return int(cursor.lastrowid)


def get_recent_indicators(limit: int = RECHECK_BATCH_LIMIT) -> list[str]:
    with closing(sqlite3.connect(DB_PATH)) as conn:
        rows = conn.execute(
            """
            SELECT indicator
            FROM checks
            GROUP BY indicator
            ORDER BY MAX(id) DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [row[0] for row in rows]


def fetch_history(selected_date: str | None = None) -> dict:
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.row_factory = sqlite3.Row

        if selected_date:
            rows = conn.execute(
                """
                SELECT * FROM checks
                WHERE checked_date = ?
                ORDER BY id DESC
                LIMIT 200
                """,
                (selected_date,),
            ).fetchall()
            country_rows = conn.execute(
                """
                SELECT country_code, COUNT(DISTINCT indicator) AS cnt
                FROM checks
                WHERE checked_date = ?
                  AND country_code IS NOT NULL
                  AND country_code != ''
                GROUP BY country_code
                ORDER BY cnt DESC
                """,
                (selected_date,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM checks
                ORDER BY id DESC
                LIMIT 200
                """
            ).fetchall()
            country_rows = conn.execute(
                """
                SELECT country_code, COUNT(DISTINCT indicator) AS cnt
                FROM checks
                WHERE country_code IS NOT NULL
                  AND country_code != ''
                GROUP BY country_code
                ORDER BY cnt DESC
                """
            ).fetchall()

        last_row = conn.execute(
            "SELECT MAX(checked_at) AS last_checked FROM checks"
        ).fetchone()
        date_rows = conn.execute(
            """
            SELECT DISTINCT checked_date
            FROM checks
            ORDER BY checked_date DESC
            LIMIT 60
            """
        ).fetchall()

    items = []
    for row in rows:
        items.append(
            {
                "id": row["id"],
                "value": row["indicator"],
                "type": row["ioc_type"],
                "overall_status": row["overall_status"],
                "score": row["score"],
                "note": row["note"],
                "findings": json.loads(row["findings_json"]),
                "geo": {
                    "ip": row["geo_ip"],
                    "country_code": row["country_code"],
                    "city": row["city"],
                    "region": row["region"],
                    "org": row["org"],
                },
                "ports_info": {
                    "ip": row["geo_ip"],
                    "ports": json.loads(row["open_ports_json"] or "[]"),
                    "vulns": json.loads(row["vulns_json"] or "[]"),
                    "status": row["ports_status"] or "N/A",
                },
                "checked_at": row["checked_at"],
                "checked_date": row["checked_date"],
            }
        )

    now_local = datetime.now().astimezone()
    return {
        "today_date": now_local.strftime("%Y-%m-%d"),
        "selected_date": selected_date,
        "last_checked": last_row["last_checked"] if last_row else None,
        "available_dates": [r["checked_date"] for r in date_rows],
        "country_counts": [
            {"country_code": r["country_code"], "count": int(r["cnt"])}
            for r in country_rows
        ],
        "items": items,
        "scheduler": dict(scheduler_state),
    }


async def recheck_saved_indicators() -> None:
    if scheduler_state["running"]:
        return

    targets = get_recent_indicators(RECHECK_BATCH_LIMIT)
    if not targets:
        scheduler_state["last_summary"] = "No saved indicators to re-check."
        return

    scheduler_state["running"] = True
    scheduler_state["last_summary"] = f"Re-checking 0/{len(targets)} item(s)..."
    completed = 0

    try:
        for idx, indicator in enumerate(targets):
            try:
                report = await run_threat_check(indicator)
                save_check(report)
                completed += 1
            except Exception:
                pass
            scheduler_state["last_summary"] = (
                f"Re-checking {completed}/{len(targets)} item(s)..."
            )
            if idx < len(targets) - 1:
                await asyncio.sleep(RECHECK_DELAY_SECONDS)

        now_local = datetime.now().astimezone()
        scheduler_state["last_cycle"] = now_local.isoformat(timespec="seconds")
        scheduler_state["last_summary"] = (
            f"Finished re-check: {completed}/{len(targets)} updated."
        )
    finally:
        scheduler_state["running"] = False


async def background_scheduler() -> None:
    while True:
        next_dt = datetime.now().astimezone() + timedelta(hours=RECHECK_HOURS)
        scheduler_state["next_run"] = next_dt.isoformat(timespec="seconds")
        await asyncio.sleep(RECHECK_HOURS * 3600)
        await recheck_saved_indicators()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    task = asyncio.create_task(background_scheduler())
    yield
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


app = FastAPI(title="Threat Intelligence Checker", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class CheckRequest(BaseModel):
    value: str


@app.get("/")
def home():
    return FileResponse(STATIC_DIR / "index.html")


@app.post("/api/check")
async def api_check(payload: CheckRequest):
    try:
        report = await run_threat_check(payload.value)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))

    report["id"] = save_check(report)
    return report


@app.get("/api/history")
def api_history(date: str | None = Query(default=None)):
    cleaned_date = (date or "").strip() or None
    if cleaned_date and not DATE_RE.fullmatch(cleaned_date):
        raise HTTPException(status_code=400, detail="Use date format YYYY-MM-DD.")
    return fetch_history(cleaned_date)


@app.post("/api/recheck")
async def api_recheck():
    if scheduler_state["running"]:
        return {
            "started": False,
            "message": "A continuous re-check is already running.",
        }

    if not get_recent_indicators(RECHECK_BATCH_LIMIT):
        return {
            "started": False,
            "message": "Check at least one IP, domain, URL, or hash first.",
        }

    task = asyncio.create_task(recheck_saved_indicators())
    bg_tasks.add(task)
    task.add_done_callback(bg_tasks.discard)

    return {
        "started": True,
        "message": "Re-checking up to 10 recent saved items in the background (spaced 16s apart for VirusTotal rate limits).",
    }