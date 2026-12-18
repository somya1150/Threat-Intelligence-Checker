import json
import sqlite3
import threading
from calendar import monthrange
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).parent / "history.db"
_lock = threading.RLock()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db() -> None:
    with _lock, _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS feeds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                feed_type TEXT NOT NULL,
                feed_path TEXT NOT NULL,
                file_date TEXT NOT NULL,
                raw_url TEXT NOT NULL,
                total_count INTEGER NOT NULL DEFAULT 0,
                scanned_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                low_count INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                pulled_at TEXT NOT NULL,
                UNIQUE(feed_type, feed_path)
            );

            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                feed_type TEXT NOT NULL,
                feed_path TEXT NOT NULL,
                file_date TEXT NOT NULL,
                seq_index INTEGER NOT NULL DEFAULT 0,
                ioc TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                group_key TEXT NOT NULL,
                scan_status TEXT NOT NULL DEFAULT 'pending',
                risk TEXT,
                flag_count INTEGER NOT NULL DEFAULT 0,
                valid_scan INTEGER NOT NULL DEFAULT 0,
                engines_json TEXT NOT NULL DEFAULT '[]',
                cache_hit INTEGER NOT NULL DEFAULT 0,
                cached_from TEXT,
                country_code TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '',
                city TEXT NOT NULL DEFAULT '',
                lat REAL,
                lon REAL,
                open_ports_json TEXT NOT NULL DEFAULT '[]',
                vulns_json TEXT NOT NULL DEFAULT '[]',
                note TEXT,
                scanned_at TEXT,
                UNIQUE(feed_type, feed_path, ioc)
            );

            CREATE INDEX IF NOT EXISTS idx_iocs_pending ON iocs(scan_status, seq_index, id);
            CREATE INDEX IF NOT EXISTS idx_iocs_group ON iocs(group_key, scan_status, cache_hit, valid_scan, scanned_at);
            CREATE INDEX IF NOT EXISTS idx_iocs_feed ON iocs(feed_type, feed_path, risk);
            CREATE INDEX IF NOT EXISTS idx_iocs_date ON iocs(feed_type, file_date);

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                tag TEXT NOT NULL,
                message TEXT NOT NULL
            );
            """
        )


def log_event(tag: str, message: str) -> None:
    ts = utc_now().strftime("%H:%M:%S")
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT INTO events (ts, tag, message) VALUES (?, ?, ?)",
            (ts, tag.upper(), message),
        )
        conn.execute(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 200)"
        )


def upsert_feed_and_iocs(
    feed_type: str,
    feed_path: str,
    file_date: str,
    raw_url: str,
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    now_s = utc_iso()
    inserted = 0
    with _lock, _connect() as conn:
        conn.execute(
            "UPDATE feeds SET is_active = 0 WHERE feed_type = ? AND feed_path != ?",
            (feed_type, feed_path),
        )
        conn.execute(
            """
            INSERT INTO feeds (feed_type, feed_path, file_date, raw_url, is_active, pulled_at)
            VALUES (?, ?, ?, ?, 1, ?)
            ON CONFLICT(feed_type, feed_path) DO UPDATE SET
                is_active = 1,
                pulled_at = excluded.pulled_at,
                raw_url = excluded.raw_url
            """,
            (feed_type, feed_path, file_date, raw_url, now_s),
        )
        for idx, item in enumerate(items, start=1):
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO iocs (
                    feed_type, feed_path, file_date, seq_index, ioc, ioc_type, group_key,
                    scan_status, country_code, open_ports_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    feed_type,
                    feed_path,
                    file_date,
                    idx,
                    item["ioc"],
                    item["ioc_type"],
                    item["group_key"],
                    item.get("fallback_country", ""),
                    json.dumps(item.get("fallback_ports", [])),
                ),
            )
            if cur.rowcount == 1:
                inserted += 1
        _recompute_feed_counts_conn(conn, feed_type, feed_path)
    return {"feed_type": feed_type, "feed_path": feed_path, "file_date": file_date, "inserted": inserted, "parsed": len(items)}


def _recompute_feed_counts_conn(conn: sqlite3.Connection, feed_type: str, feed_path: str) -> None:
    if feed_type == "manual":
        return
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_cnt,
            SUM(CASE WHEN scan_status = 'scanned' THEN 1 ELSE 0 END) AS scanned_cnt,
            SUM(CASE WHEN scan_status = 'scanned' AND risk = 'High' THEN 1 ELSE 0 END) AS high_cnt,
            SUM(CASE WHEN scan_status = 'scanned' AND risk = 'Medium' THEN 1 ELSE 0 END) AS med_cnt,
            SUM(CASE WHEN scan_status = 'scanned' AND risk = 'Low' THEN 1 ELSE 0 END) AS low_cnt
        FROM iocs
        WHERE feed_type = ? AND feed_path = ?
        """,
        (feed_type, feed_path),
    ).fetchone()
    conn.execute(
        """
        UPDATE feeds
        SET total_count = ?, scanned_count = ?, high_count = ?, medium_count = ?, low_count = ?
        WHERE feed_type = ? AND feed_path = ?
        """,
        (
            row["total_cnt"] or 0,
            row["scanned_cnt"] or 0,
            row["high_cnt"] or 0,
            row["med_cnt"] or 0,
            row["low_cnt"] or 0,
            feed_type,
            feed_path,
        ),
    )


def get_cached_group(group_key: str) -> dict[str, Any] | None:
    cutoff = utc_iso(utc_now() - timedelta(hours=24))
    with _lock, _connect() as conn:
        row = conn.execute(
            """
            SELECT * FROM iocs
            WHERE group_key = ?
              AND scan_status = 'scanned'
              AND cache_hit = 0
              AND valid_scan = 1
              AND scanned_at >= ?
            ORDER BY scanned_at DESC
            LIMIT 1
            """,
            (group_key, cutoff),
        ).fetchone()
        return dict(row) if row else None


def count_hashes_scanned_today_utc() -> int:
    start_of_day = utc_now().strftime("%Y-%m-%dT00:00:00Z")
    with _lock, _connect() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM iocs
            WHERE ioc_type = 'hash'
              AND scan_status = 'scanned'
              AND cache_hit = 0
              AND scanned_at >= ?
            """,
            (start_of_day,),
        ).fetchone()
        return int(row["cnt"] or 0)


def get_next_pending_ioc(skip_hashes: bool = False) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        if skip_hashes:
            row = conn.execute(
                """
                SELECT * FROM iocs
                WHERE scan_status = 'pending' AND ioc_type != 'hash'
                ORDER BY id ASC LIMIT 1
                """
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT * FROM iocs
                WHERE scan_status = 'pending'
                ORDER BY id ASC LIMIT 1
                """
            ).fetchone()
        return dict(row) if row else None


def update_scanned_ioc(row_id: int, feed_type: str, feed_path: str, result: dict[str, Any]) -> None:
    now_s = utc_iso()
    with _lock, _connect() as conn:
        existing = conn.execute(
            "SELECT country_code, open_ports_json FROM iocs WHERE id = ?",
            (row_id,),
        ).fetchone()
        cc = (result.get("country_code") or (existing["country_code"] if existing else "") or "").upper()
        ports = result.get("open_ports")
        if not ports and existing:
            ports = json.loads(existing["open_ports_json"] or "[]")
        conn.execute(
            """
            UPDATE iocs SET
                scan_status = 'scanned',
                risk = ?,
                flag_count = ?,
                valid_scan = ?,
                engines_json = ?,
                cache_hit = ?,
                cached_from = ?,
                country_code = ?,
                region = ?,
                city = ?,
                lat = ?,
                lon = ?,
                open_ports_json = ?,
                vulns_json = ?,
                scanned_at = ?
            WHERE id = ?
            """,
            (
                result["risk"],
                result["flag_count"],
                1 if result.get("valid_scan", True) else 0,
                json.dumps(result.get("engines", [])),
                1 if result.get("cache_hit") else 0,
                result.get("cached_from"),
                cc,
                result.get("region") or "",
                result.get("city") or "",
                result.get("lat"),
                result.get("lon"),
                json.dumps(ports or []),
                json.dumps(result.get("vulns") or []),
                now_s,
                row_id,
            ),
        )
        _recompute_feed_counts_conn(conn, feed_type, feed_path)


def save_manual_check(
    ioc: str,
    ioc_type: str,
    group_key: str,
    note: str | None,
    result: dict[str, Any],
) -> dict[str, Any]:
    now_s = utc_iso()
    today_s = utc_now().strftime("%Y-%m-%d")
    with _lock, _connect() as conn:
        conn.execute(
            """
            INSERT INTO iocs (
                feed_type, feed_path, file_date, seq_index, ioc, ioc_type, group_key,
                scan_status, risk, flag_count, valid_scan, engines_json, cache_hit, cached_from,
                country_code, region, city, lat, lon, open_ports_json, vulns_json, note, scanned_at
            )
            VALUES ('manual', 'manual', ?, 0, ?, ?, ?, 'scanned', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed_type, feed_path, ioc) DO UPDATE SET
                file_date = excluded.file_date,
                risk = excluded.risk,
                flag_count = excluded.flag_count,
                valid_scan = excluded.valid_scan,
                engines_json = excluded.engines_json,
                cache_hit = excluded.cache_hit,
                cached_from = excluded.cached_from,
                country_code = excluded.country_code,
                region = excluded.region,
                city = excluded.city,
                lat = excluded.lat,
                lon = excluded.lon,
                open_ports_json = excluded.open_ports_json,
                vulns_json = excluded.vulns_json,
                note = excluded.note,
                scanned_at = excluded.scanned_at
            """,
            (
                today_s,
                ioc,
                ioc_type,
                group_key,
                result["risk"],
                result["flag_count"],
                1 if result.get("valid_scan", True) else 0,
                json.dumps(result.get("engines", [])),
                1 if result.get("cache_hit") else 0,
                result.get("cached_from"),
                (result.get("country_code") or "").upper(),
                result.get("region") or "",
                result.get("city") or "",
                result.get("lat"),
                result.get("lon"),
                json.dumps(result.get("open_ports") or []),
                json.dumps(result.get("vulns") or []),
                note,
                now_s,
            ),
        )
    return {
        "ioc": ioc,
        "ioc_type": ioc_type,
        "group_key": group_key,
        "note": note,
        "scanned_at": now_s,
        **result,
    }


def get_feeds(feed_type: str | None = None) -> list[dict[str, Any]]:
    with _lock, _connect() as conn:
        if feed_type:
            rows = conn.execute(
                "SELECT * FROM feeds WHERE feed_type = ? ORDER BY file_date DESC, pulled_at DESC",
                (feed_type,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM feeds ORDER BY feed_type ASC, file_date DESC, pulled_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]


def get_active_feed(feed_type: str) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM feeds WHERE feed_type = ? AND is_active = 1 ORDER BY pulled_at DESC LIMIT 1",
            (feed_type,),
        ).fetchone()
        return dict(row) if row else None


def _resolve_feed_path(conn: sqlite3.Connection, feed_type: str, feed_path: str | None) -> str | None:
    if feed_path:
        return feed_path
    row = conn.execute(
        "SELECT feed_path FROM feeds WHERE feed_type = ? AND is_active = 1 ORDER BY pulled_at DESC LIMIT 1",
        (feed_type,),
    ).fetchone()
    return row["feed_path"] if row else None


def get_map_data(feed_type: str, feed_path: str | None = None) -> dict[str, Any]:
    with _lock, _connect() as conn:
        active_path = _resolve_feed_path(conn, feed_type, feed_path)
        if not active_path:
            return {"feed_path": None, "markers": [], "top_regions": [], "total_tracked": 0}

        rows = conn.execute(
            """
            SELECT ioc, risk, flag_count, country_code, region, city, lat, lon, cache_hit, cached_from
            FROM iocs
            WHERE feed_type = ? AND feed_path = ? AND scan_status = 'scanned'
            """,
            (feed_type, active_path),
        ).fetchall()

        total_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM iocs WHERE feed_type = ? AND feed_path = ?",
            (feed_type, active_path),
        ).fetchone()

        markers = []
        regions: dict[str, dict[str, Any]] = {}
        for r in rows:
            cc = (r["country_code"] or "").upper()
            if cc:
                bucket = regions.setdefault(cc, {"country_code": cc, "total": 0, "high": 0, "medium": 0, "low": 0})
                bucket["total"] += 1
                rk = (r["risk"] or "Low").lower()
                if rk in ("high", "medium", "low"):
                    bucket[rk] += 1
            if r["lat"] is not None and r["lon"] is not None:
                markers.append({
                    "ioc": r["ioc"],
                    "risk": r["risk"] or "Low",
                    "flag_count": r["flag_count"] or 0,
                    "country_code": cc,
                    "region": r["region"],
                    "city": r["city"],
                    "lat": r["lat"],
                    "lon": r["lon"],
                    "cache_hit": bool(r["cache_hit"]),
                    "cached_from": r["cached_from"],
                })

        top_regions = sorted(regions.values(), key=lambda x: (-x["total"], -x["high"], x["country_code"]))[:10]
        return {
            "feed_path": active_path,
            "markers": markers,
            "top_regions": top_regions,
            "total_tracked": int(total_row["cnt"] or 0),
        }


def get_kpi_data(feed_type: str, month: str | None = None, feed_path: str | None = None) -> dict[str, Any]:
    target_month = month or utc_now().strftime("%Y-%m")
    year, mon = map(int, target_month.split("-"))
    days_in_month = monthrange(year, mon)[1]

    with _lock, _connect() as conn:
        active_path = _resolve_feed_path(conn, feed_type, feed_path)
        active = {"high": 0, "medium": 0, "low": 0, "pending": 0}
        if active_path:
            r = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN scan_status='scanned' AND risk='High' THEN 1 ELSE 0 END) AS high,
                    SUM(CASE WHEN scan_status='scanned' AND risk='Medium' THEN 1 ELSE 0 END) AS medium,
                    SUM(CASE WHEN scan_status='scanned' AND risk='Low' THEN 1 ELSE 0 END) AS low,
                    SUM(CASE WHEN scan_status='pending' THEN 1 ELSE 0 END) AS pending
                FROM iocs WHERE feed_type = ? AND feed_path = ?
                """,
                (feed_type, active_path),
            ).fetchone()
            active = {k: int(r[k] or 0) for k in ("high", "medium", "low", "pending")}

        m_rows = conn.execute(
            """
            SELECT file_date, scan_status, risk, COUNT(*) AS cnt
            FROM iocs
            WHERE feed_type = ? AND file_date LIKE ?
            GROUP BY file_date, scan_status, risk
            """,
            (feed_type, f"{target_month}-%"),
        ).fetchall()

        day_map: dict[int, dict[str, int]] = {
            d: {"day": d, "total": 0, "high": 0, "medium": 0, "low": 0, "pending": 0}
            for d in range(1, days_in_month + 1)
        }
        monthly = {"high": 0, "medium": 0, "low": 0, "pending": 0, "total": 0}
        for row in m_rows:
            cnt = int(row["cnt"] or 0)
            monthly["total"] += cnt
            try:
                day_num = int(row["file_date"].split("-")[2])
            except (IndexError, ValueError):
                continue
            if day_num not in day_map:
                continue
            day_map[day_num]["total"] += cnt
            if row["scan_status"] == "pending":
                day_map[day_num]["pending"] += cnt
                monthly["pending"] += cnt
            else:
                rk = (row["risk"] or "Low").lower()
                if rk in ("high", "medium", "low"):
                    day_map[day_num][rk] += cnt
                    monthly[rk] += cnt

        return {
            "feed_type": feed_type,
            "feed_path": active_path,
            "month": target_month,
            "active": active,
            "monthly_status": monthly,
            "heatmap": list(day_map.values()),
        }


def get_iocs(
    feed_type: str,
    feed_path: str | None = None,
    risk: str | None = None,
    date_filter: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    with _lock, _connect() as conn:
        clauses = ["feed_type = ?"]
        params: list[Any] = [feed_type]
        if feed_path:
            clauses.append("feed_path = ?")
            params.append(feed_path)
        if risk and risk in ("High", "Medium", "Low"):
            clauses.append("scan_status = 'scanned' AND risk = ?")
            params.append(risk)
        if date_filter:
            clauses.append("file_date = ?")
            params.append(date_filter)
        params.append(max(1, min(limit, 500)))
        sql = f"""
            SELECT id, feed_type, feed_path, file_date, ioc, ioc_type, group_key,
                   scan_status, risk, flag_count, cache_hit, cached_from,
                   country_code, region, city, open_ports_json, vulns_json, engines_json, scanned_at
            FROM iocs
            WHERE {' AND '.join(clauses)}
            ORDER BY
                CASE risk WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END,
                flag_count DESC,
                id DESC
            LIMIT ?
        """
        rows = conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["open_ports"] = json.loads(d.pop("open_ports_json") or "[]")
            d["vulns"] = json.loads(d.pop("vulns_json") or "[]")
            d["engines"] = json.loads(d.pop("engines_json") or "[]")
            out.append(d)
        return out


def get_telemetry_snapshot() -> dict[str, Any]:
    with _lock, _connect() as conn:
        counts = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN scan_status = 'scanned' THEN 1 ELSE 0 END) AS scanned,
                SUM(CASE WHEN scan_status = 'scanned' AND cache_hit = 1 THEN 1 ELSE 0 END) AS cache_hits,
                SUM(CASE WHEN scan_status = 'scanned' AND cache_hit = 0 THEN 1 ELSE 0 END) AS api_scans,
                SUM(CASE WHEN scan_status = 'scanned' AND risk = 'High' THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN scan_status = 'scanned' AND risk = 'Medium' THEN 1 ELSE 0 END) AS medium,
                SUM(CASE WHEN scan_status = 'scanned' AND risk = 'Low' THEN 1 ELSE 0 END) AS low
            FROM iocs
            WHERE feed_type != 'manual'
            """
        ).fetchone()
        events = conn.execute(
            "SELECT ts, tag, message FROM events ORDER BY id DESC LIMIT 40"
        ).fetchall()
        latest = conn.execute(
            """
            SELECT ioc, ioc_type, risk, flag_count, country_code, cache_hit, cached_from, scanned_at
            FROM iocs
            WHERE scan_status = 'scanned' AND feed_type != 'manual'
            ORDER BY scanned_at DESC LIMIT 12
            """
        ).fetchall()
        return {
            "total": int(counts["total"] or 0),
            "scanned": int(counts["scanned"] or 0),
            "cache_hits": int(counts["cache_hits"] or 0),
            "api_scans": int(counts["api_scans"] or 0),
            "high": int(counts["high"] or 0),
            "medium": int(counts["medium"] or 0),
            "low": int(counts["low"] or 0),
            "events": [dict(e) for e in events],
            "latest": [dict(x) for x in latest],
            "hashes_today_utc": count_hashes_scanned_today_utc(),
        }