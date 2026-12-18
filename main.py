import asyncio
import csv
import io
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import db
import feeds
from providers import get_api_key_status, run_consensus_scan

load_dotenv()

BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"
DAILY_HASH_CAP = int(os.getenv("DAILY_HASH_CAP", "100"))
MAX_FEED_ITEMS = int(os.getenv("MAX_FEED_ITEMS", "60"))
MAX_HASH_INGEST = int(os.getenv("MAX_HASH_INGEST", "200"))

_scanner_state: dict[str, Any] = {
    "status": "Engine Ready",
    "current_ioc": "Idle",
    "detail": "Waiting for queued threat feeds...",
}
_latest_remote_cache: dict[str, dict[str, str] | None] = {"ip": None, "domain": None, "hash": None}


def _safe_csv_cell(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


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
                        "status": f"Hash Quota ({hashes_today}/{DAILY_HASH_CAP})",
                        "current_ioc": "Paused (hashes)",
                        "detail": "Resumes automatically at 00:00 UTC.",
                    })
                    if not quota_logged:
                        db.log_event("QUOTA", f"Reached {DAILY_HASH_CAP} hashes/day UTC cap; pausing hash queue.")
                        quota_logged = True
                else:
                    quota_logged = False
                    _scanner_state.update({
                        "status": "Engine Ready",
                        "current_ioc": "Idle",
                        "detail": "All queued indicators scanned.",
                    })
                await asyncio.sleep(2.5)
                continue

            quota_logged = False
            ioc = row["ioc"]
            ioc_type = row["ioc_type"]
            _scanner_state.update({
                "status": "Scanning",
                "current_ioc": ioc,
                "detail": f"Checking {ioc_type.upper()} • {row['feed_path']}",
            })

            cached = db.get_cached_group(row["group_key"])
            if cached:
                cached_meta = db._jload(cached.get("meta_json"), {})
                result = {
                    "risk": cached["risk"],
                    "priority": cached.get("priority") or cached["risk"],
                    "flag_count": cached["flag_count"],
                    "valid_scan": True,
                    "engines": db._jload(cached.get("engines_json"), []),
                    "meta": cached_meta,
                    "cache_hit": True,
                    "cached_from": cached["ioc"],
                    "country_code": cached["country_code"],
                    "region": cached["region"],
                    "city": cached["city"],
                    "lat": cached["lat"],
                    "lon": cached["lon"],
                    "open_ports": db._jload(cached.get("open_ports_json"), []),
                    "vulns": db._jload(cached.get("vulns_json"), []),
                    "c2_tag": row.get("c2_tag") or cached.get("c2_tag") or "",
                }
                db.update_scanned_ioc(row["id"], row["feed_type"], row["feed_path"], result)
                db.log_event("CACHE", f"{ioc} inherited {result['priority']} via {cached['ioc']}")
            else:
                sighting = [{
                    "source_name": row.get("source_name") or row["feed_type"].upper(),
                    "feed_path": row["feed_path"],
                    "file_date": row["file_date"],
                    "c2_tag": row.get("c2_tag") or "",
                    "pulled_at": row.get("feed_imported_at") or "",
                }]
                result = await run_consensus_scan(
                    ioc,
                    ioc_type,
                    c2_tag=row.get("c2_tag") or "",
                    feed_sightings=sighting,
                )
                db.update_scanned_ioc(row["id"], row["feed_type"], row["feed_path"], result)
                db.log_event(
                    "SCAN",
                    f"{ioc} -> {result['priority']} ({result['meta']['score_100']}/100, {result['flag_count']} flag(s))",
                )
                await asyncio.sleep(0.25)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            db.log_event("ERROR", f"Scanner error: {type(exc).__name__}: {exc}")
            await asyncio.sleep(4.0)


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
    days: int = 1


class CheckRequest(BaseModel):
    value: str
    force_refresh: bool = False


@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
async def api_health():
    keys = get_api_key_status()
    configured = sum(1 for v in keys.values() if v)
    return {
        "status": "ok",
        "scanner": _scanner_state["status"],
        "api_keys": keys,
        "keys_configured": configured,
        "keys_total": len(keys),
    }


@app.get("/api/feeds/status")
async def api_feeds_status():
    out = {}
    for ft in ("ip", "domain", "hash"):
        active = db.get_active_feed(ft)
        latest = _latest_remote_cache.get(ft)
        has_newer = bool(latest and (not active or latest["path"] != active["feed_path"]))
        out[ft] = {"active": active, "latest_remote": latest, "has_newer": has_newer}
    return out


@app.post("/api/feeds/pull")
async def api_feeds_pull(payload: PullRequest):
    ft = payload.feed_type.lower().strip()
    if ft not in ("ip", "domain", "hash"):
        raise HTTPException(status_code=400, detail="feed_type must be ip, domain, or hash.")
    pull_days = 1 if ft == "hash" else max(1, min(int(payload.days or 1), 7))
    limit = MAX_HASH_INGEST if ft == "hash" else MAX_FEED_ITEMS

    pulled: list[dict[str, Any]] = []
    try:
        owner, repo, _ = feeds.FEED_REPOS[ft]
        use_api_fallback = False
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(45.0, connect=12.0),
            follow_redirects=True,
        ) as client:
            discovered = await feeds.discover_feeds(client, ft)
            if not discovered:
                raise HTTPException(status_code=404, detail=f"No feed files found for {ft}.")
            _latest_remote_cache[ft] = discovered[0]
            for idx, entry in enumerate(discovered[:pull_days]):
                raw_resp = None
                if not use_api_fallback:
                    try:
                        raw_resp = await client.get(entry["raw_url"], headers=feeds._gh_headers())
                        raw_resp.raise_for_status()
                    except httpx.RequestError:
                        use_api_fallback = True
                if use_api_fallback or raw_resp is None:
                    api_url = f"https://api.github.com/repos/{owner}/{repo}/contents/{entry['path']}?ref=main"
                    raw_headers = {**feeds._gh_headers(), "Accept": "application/vnd.github.raw+json"}
                    raw_resp = await client.get(api_url, headers=raw_headers)
                    raw_resp.raise_for_status()
                items = feeds.parse_feed_text(raw_resp.text, ft, limit=limit)
                file_date = entry["file_date"] or db.utc_now().strftime("%Y-%m-%d")
                summary = db.upsert_feed_and_iocs(
                    ft,
                    entry["path"],
                    entry["source_name"],
                    file_date,
                    entry["raw_url"],
                    items,
                    mark_active=(idx == 0),
                )
                pulled.append(summary)
                db.log_event("FEED", f"Pulled {entry['path']} ({summary['inserted']} new / {summary['parsed']} parsed)")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Feed pull failed: {type(exc).__name__}: {exc}")

    return {
        "feed_type": ft,
        "pulled_files": len(pulled),
        "total_inserted": sum(p["inserted"] for p in pulled),
        "total_parsed": sum(p["parsed"] for p in pulled),
        "latest_path": pulled[0]["feed_path"] if pulled else "",
        "details": pulled,
    }


@app.get("/api/feeds/history")
async def api_feeds_history(feed_type: str | None = Query(default=None)):
    return {"feeds": db.get_feeds(feed_type)}


@app.get("/api/scanner/live")
async def api_scanner_live():
    snap = db.get_telemetry_snapshot()
    return {"state": _scanner_state, "daily_hash_cap": DAILY_HASH_CAP, **snap}


@app.get("/api/dashboard/overview")
async def api_dashboard_overview(
    feed_type: str = Query(default="ip"),
    days: int = Query(default=7),
    month: str | None = Query(default=None),
    date: str | None = Query(default=None),
):
    return db.get_overview_data(feed_type=feed_type, days=days, month=month, date_filter=date)


@app.get("/api/dashboard/kpi")
async def api_dashboard_kpi(
    feed_type: str = Query(default="ip"),
    month: str | None = Query(default=None),
    feed_path: str | None = Query(default=None),
):
    return db.get_kpi_data(feed_type, month, feed_path)


@app.get("/api/iocs")
async def api_iocs(
    feed_type: str | None = Query(default=None),
    feed_path: str | None = Query(default=None),
    risk: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    date: str | None = Query(default=None),
    days: int | None = Query(default=None),
    q: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=100),
    offset: int = Query(default=0),
):
    return db.get_iocs(
        feed_type=feed_type,
        feed_path=feed_path,
        risk=risk,
        priority=priority,
        date_filter=date,
        days=days,
        q=q,
        scan_status=status,
        limit=limit,
        offset=offset,
    )


@app.get("/api/iocs/{row_id}")
async def api_ioc_detail(row_id: int):
    row = db.get_ioc_by_id(row_id)
    if not row:
        raise HTTPException(status_code=404, detail="Indicator record not found.")
    return row


@app.post("/api/iocs/{row_id}/rescan")
async def api_ioc_rescan(row_id: int):
    row = db.get_ioc_by_id(row_id)
    if not row:
        raise HTTPException(status_code=404, detail="Indicator record not found.")
    sightings = db.find_feed_sightings(row["ioc"])
    result = await run_consensus_scan(
        row["ioc"],
        row["ioc_type"],
        c2_tag=row.get("c2_tag") or "",
        feed_sightings=sightings,
    )
    db.update_scanned_ioc(row["id"], row["feed_type"], row["feed_path"], result)
    db.log_event("RESCAN", f"{row['ioc']} -> {result['priority']} ({result['meta']['score_100']}/100)")
    return db.get_ioc_by_id(row_id)


@app.post("/api/check")
async def api_check(payload: CheckRequest):
    try:
        ioc, ioc_type, note = feeds.normalize_ioc(payload.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    group_key = feeds.compute_group_key(ioc, ioc_type)
    sightings = db.find_feed_sightings(ioc)
    cached = None if payload.force_refresh else db.get_cached_group(group_key)

    if cached:
        cached_meta = db._jload(cached.get("meta_json"), {})
        if sightings and not cached_meta.get("feed_sightings"):
            cached_meta["feed_sightings"] = sightings
        result = {
            "risk": cached["risk"],
            "priority": cached.get("priority") or cached["risk"],
            "flag_count": cached["flag_count"],
            "valid_scan": True,
            "engines": db._jload(cached.get("engines_json"), []),
            "meta": cached_meta,
            "cache_hit": True,
            "cached_from": cached["ioc"],
            "country_code": cached["country_code"],
            "region": cached["region"],
            "city": cached["city"],
            "lat": cached["lat"],
            "lon": cached["lon"],
            "open_ports": db._jload(cached.get("open_ports_json"), []),
            "vulns": db._jload(cached.get("vulns_json"), []),
            "c2_tag": cached.get("c2_tag") or (sightings[0].get("c2_tag", "") if sightings else ""),
        }
    else:
        result = await run_consensus_scan(ioc, ioc_type, feed_sightings=sightings)

    return db.save_manual_check(ioc, ioc_type, group_key, note, result)


@app.get("/api/export/csv")
async def api_export_csv(
    feed_type: str | None = Query(default=None),
    date: str | None = Query(default=None),
    days: int | None = Query(default=None),
    q: str | None = Query(default=None),
    priority: str | None = Query(default=None),
):
    data = db.get_iocs(feed_type=feed_type, date_filter=date, days=days, q=q, priority=priority, limit=500)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["IOC", "Type", "Source", "C2 Tag", "Priority", "Score / 100", "Live Flags", "Sources Responded", "Country", "City", "Open Ports", "CVEs", "Date (UTC)", "Scan Status", "Cached From"])
    for r in data["items"]:
        m = r.get("meta") or {}
        writer.writerow([
            _safe_csv_cell(r["ioc"]),
            _safe_csv_cell(r["ioc_type"]),
            _safe_csv_cell(r.get("source_name") or r["feed_path"]),
            _safe_csv_cell(r.get("c2_tag") or ""),
            _safe_csv_cell(r.get("priority") or r.get("risk") or "Pending"),
            _safe_csv_cell(r.get("score_100", 0)),
            _safe_csv_cell(r.get("flag_count", 0)),
            _safe_csv_cell(f"{m.get('sources_responded', 0)}/{m.get('sources_total', 0)}"),
            _safe_csv_cell(r.get("country_code") or ""),
            _safe_csv_cell(r.get("city") or ""),
            _safe_csv_cell(" ".join(str(p) for p in r.get("open_ports", []))),
            _safe_csv_cell(" ".join(r.get("vulns", []))),
            _safe_csv_cell(r.get("file_date") or ""),
            _safe_csv_cell(r.get("scan_status") or ""),
            _safe_csv_cell(r.get("cached_from") or ""),
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="threat_intelligence_export.csv"'},
    )