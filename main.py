import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import db
import feeds
from providers import run_consensus_scan

load_dotenv()

BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
DAILY_HASH_CAP = int(os.getenv("DAILY_HASH_CAP", "100"))
MAX_FEED_ITEMS = int(os.getenv("MAX_FEED_ITEMS", "100"))
MAX_HASH_INGEST = int(os.getenv("MAX_HASH_INGEST", "200"))

_scanner_state: dict[str, Any] = {
    "status": "Idle / Completed",
    "current_ioc": "Idle",
    "detail": "Waiting for queued CSV feeds...",
}
_latest_remote_cache: dict[str, dict[str, str] | None] = {"ip": None, "domain": None, "hash": None}


async def _background_scanner() -> None:
    db.log_event("BOOT", "Continuous background scanner started.")
    quota_logged = False
    while True:
        try:
            hashes_today = db.count_hashes_scanned_today_utc()
            skip_hashes = hashes_today >= DAILY_HASH_CAP
            row = db.get_next_pending_ioc(skip_hashes=skip_hashes)
            if not row:
                if skip_hashes and db.get_next_pending_ioc(skip_hashes=False):
                    _scanner_state.update({
                        "status": f"Daily Hash Quota ({hashes_today}/{DAILY_HASH_CAP} UTC)",
                        "current_ioc": "Paused (hashes)",
                        "detail": "Resumes automatically at 00:00 UTC.",
                    })
                    if not quota_logged:
                        db.log_event("QUOTA", f"Reached {DAILY_HASH_CAP} hashes/day UTC cap; pausing hash queue.")
                        quota_logged = True
                else:
                    quota_logged = False
                    _scanner_state.update({
                        "status": "Idle / Completed",
                        "current_ioc": "Idle",
                        "detail": "Waiting for queued CSV feeds...",
                    })
                await asyncio.sleep(2.5)
                continue

            quota_logged = False
            ioc = row["ioc"]
            ioc_type = row["ioc_type"]
            _scanner_state.update({
                "status": "Scanning",
                "current_ioc": ioc,
                "detail": f"Checking {ioc_type.upper()} ({row['feed_path']})",
            })

            cached = db.get_cached_group(row["group_key"])
            if cached:
                result = {
                    "risk": cached["risk"],
                    "flag_count": cached["flag_count"],
                    "valid_scan": True,
                    "engines": json.loads(cached["engines_json"] or "[]"),
                    "cache_hit": True,
                    "cached_from": cached["ioc"],
                    "country_code": cached["country_code"],
                    "region": cached["region"],
                    "city": cached["city"],
                    "lat": cached["lat"],
                    "lon": cached["lon"],
                    "open_ports": json.loads(cached["open_ports_json"] or "[]"),
                    "vulns": json.loads(cached["vulns_json"] or "[]"),
                }
                db.update_scanned_ioc(row["id"], row["feed_type"], row["feed_path"], result)
                db.log_event("CACHE", f"{ioc} inherited {result['risk']} ({result['flag_count']}/5) via {cached['ioc']}")
            else:
                result = await run_consensus_scan(ioc, ioc_type)
                db.update_scanned_ioc(row["id"], row["feed_type"], row["feed_path"], result)
                db.log_event("SCAN", f"{ioc} -> {result['risk']} ({result['flag_count']}/5)")
                await asyncio.sleep(0.25)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            db.log_event("ERROR", f"Scanner error: {type(exc).__name__}: {exc}")
            await asyncio.sleep(5.0)


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    task = asyncio.create_task(_background_scanner())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="Threat Intelligence Checker", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class PullRequest(BaseModel):
    feed_type: str = "ip"


class CheckRequest(BaseModel):
    value: str


@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
async def api_health():
    return {"status": "ok", "scanner": _scanner_state["status"]}


@app.get("/api/feeds/status")
async def api_feeds_status():
    out = {}
    for ft in ("ip", "domain", "hash"):
        active = db.get_active_feed(ft)
        latest = _latest_remote_cache.get(ft)
        has_newer = bool(latest and (not active or latest["path"] != active["feed_path"]))
        out[ft] = {
            "active": active,
            "latest_remote": latest,
            "has_newer": has_newer,
        }
    return out


@app.post("/api/feeds/pull")
async def api_feeds_pull(payload: PullRequest):
    ft = payload.feed_type.lower().strip()
    if ft not in ("ip", "domain", "hash"):
        raise HTTPException(status_code=400, detail="feed_type must be ip, domain, or hash.")
    limit = MAX_HASH_INGEST if ft == "hash" else MAX_FEED_ITEMS
    try:
        async with httpx.AsyncClient(timeout=25.0) as client:
            discovered = await feeds.discover_feeds(client, ft)
            if not discovered:
                raise HTTPException(status_code=404, detail=f"No feed files found for {ft}.")
            newest = discovered[0]
            _latest_remote_cache[ft] = newest
            raw_resp = await client.get(newest["raw_url"], headers=feeds._gh_headers())
            raw_resp.raise_for_status()
            items = feeds.parse_feed_text(raw_resp.text, ft, limit=limit)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Feed pull failed: {type(exc).__name__}: {exc}")

    file_date = newest["file_date"] or db.utc_now().strftime("%Y-%m-%d")
    summary = db.upsert_feed_and_iocs(ft, newest["path"], file_date, newest["raw_url"], items)
    db.log_event("FEED", f"Pulled {newest['path']} ({summary['inserted']} new / {summary['parsed']} parsed)")
    return summary


@app.get("/api/feeds/history")
async def api_feeds_history(feed_type: str | None = Query(default=None)):
    return {"feeds": db.get_feeds(feed_type)}


@app.get("/api/scanner/live")
async def api_scanner_live():
    snap = db.get_telemetry_snapshot()
    return {
        "state": _scanner_state,
        "daily_hash_cap": DAILY_HASH_CAP,
        **snap,
    }


@app.get("/api/dashboard/map")
async def api_dashboard_map(feed_type: str = Query(default="ip"), feed_path: str | None = Query(default=None)):
    return db.get_map_data(feed_type, feed_path)


@app.get("/api/dashboard/kpi")
async def api_dashboard_kpi(
    feed_type: str = Query(default="ip"),
    month: str | None = Query(default=None),
    feed_path: str | None = Query(default=None),
):
    return db.get_kpi_data(feed_type, month, feed_path)


@app.get("/api/iocs")
async def api_iocs(
    feed_type: str = Query(default="ip"),
    feed_path: str | None = Query(default=None),
    risk: str | None = Query(default=None),
    date: str | None = Query(default=None),
    limit: int = Query(default=200),
):
    return {"items": db.get_iocs(feed_type, feed_path, risk, date, limit)}


@app.post("/api/check")
async def api_check(payload: CheckRequest):
    try:
        ioc, ioc_type, note = feeds.normalize_ioc(payload.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    group_key = feeds.compute_group_key(ioc, ioc_type)
    cached = db.get_cached_group(group_key)
    if cached:
        result = {
            "risk": cached["risk"],
            "flag_count": cached["flag_count"],
            "valid_scan": True,
            "engines": json.loads(cached["engines_json"] or "[]"),
            "cache_hit": True,
            "cached_from": cached["ioc"],
            "country_code": cached["country_code"],
            "region": cached["region"],
            "city": cached["city"],
            "lat": cached["lat"],
            "lon": cached["lon"],
            "open_ports": json.loads(cached["open_ports_json"] or "[]"),
            "vulns": json.loads(cached["vulns_json"] or "[]"),
        }
    else:
        result = await run_consensus_scan(ioc, ioc_type)

    return db.save_manual_check(ioc, ioc_type, group_key, note, result)