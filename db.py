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


def _jload(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return fallback


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def _hydrate_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    d = dict(row)
    d["open_ports"] = _jload(d.pop("open_ports_json", "[]"), [])
    d["vulns"] = _jload(d.pop("vulns_json", "[]"), [])
    d["engines"] = _jload(d.pop("engines_json", "[]"), [])
    d["meta"] = _jload(d.pop("meta_json", "{}"), {})
    if not d.get("priority"):
        d["priority"] = d.get("risk") or "Pending"
    if d.get("score_100") is None:
        d["score_100"] = d["meta"].get("score_100", 0)
    return d


def init_db() -> None:
    with _lock, _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS feeds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                feed_type TEXT NOT NULL,
                feed_path TEXT NOT NULL,
                source_name TEXT NOT NULL DEFAULT '',
                file_date TEXT NOT NULL,
                raw_url TEXT NOT NULL,
                total_count INTEGER NOT NULL DEFAULT 0,
                scanned_count INTEGER NOT NULL DEFAULT 0,
                critical_count INTEGER NOT NULL DEFAULT 0,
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
                source_name TEXT NOT NULL DEFAULT '',
                file_date TEXT NOT NULL,
                seq_index INTEGER NOT NULL DEFAULT 0,
                ioc TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                group_key TEXT NOT NULL,
                c2_tag TEXT NOT NULL DEFAULT '',
                scan_status TEXT NOT NULL DEFAULT 'pending',
                risk TEXT,
                priority TEXT,
                score_100 INTEGER NOT NULL DEFAULT 0,
                flag_count INTEGER NOT NULL DEFAULT 0,
                valid_scan INTEGER NOT NULL DEFAULT 0,
                engines_json TEXT NOT NULL DEFAULT '[]',
                meta_json TEXT NOT NULL DEFAULT '{}',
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

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                tag TEXT NOT NULL,
                message TEXT NOT NULL
            );
            """
        )

        # Auto-migrate older databases cleanly
        f_cols = {r["name"] for r in conn.execute("PRAGMA table_info(feeds)").fetchall()}
        if "source_name" not in f_cols:
            conn.execute("ALTER TABLE feeds ADD COLUMN source_name TEXT NOT NULL DEFAULT ''")
        if "critical_count" not in f_cols:
            conn.execute("ALTER TABLE feeds ADD COLUMN critical_count INTEGER NOT NULL DEFAULT 0")

        i_cols = {r["name"] for r in conn.execute("PRAGMA table_info(iocs)").fetchall()}
        if "source_name" not in i_cols:
            conn.execute("ALTER TABLE iocs ADD COLUMN source_name TEXT NOT NULL DEFAULT ''")
        if "c2_tag" not in i_cols:
            conn.execute("ALTER TABLE iocs ADD COLUMN c2_tag TEXT NOT NULL DEFAULT ''")
        if "priority" not in i_cols:
            conn.execute("ALTER TABLE iocs ADD COLUMN priority TEXT")
            conn.execute("UPDATE iocs SET priority = risk WHERE priority IS NULL AND risk IS NOT NULL")
        if "score_100" not in i_cols:
            conn.execute("ALTER TABLE iocs ADD COLUMN score_100 INTEGER NOT NULL DEFAULT 0")
        if "meta_json" not in i_cols:
            conn.execute("ALTER TABLE iocs ADD COLUMN meta_json TEXT NOT NULL DEFAULT '{}'")

        conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_iocs_pending ON iocs(scan_status, id);
            CREATE INDEX IF NOT EXISTS idx_iocs_group ON iocs(group_key, scan_status, cache_hit, valid_scan, scanned_at);
            CREATE INDEX IF NOT EXISTS idx_iocs_feed ON iocs(feed_type, feed_path, risk);
            CREATE INDEX IF NOT EXISTS idx_iocs_date ON iocs(feed_type, file_date);
            CREATE INDEX IF NOT EXISTS idx_iocs_val ON iocs(ioc);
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
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 250)"
        )


def upsert_feed_and_iocs(
    feed_type: str,
    feed_path: str,
    source_name: str,
    file_date: str,
    raw_url: str,
    items: list[dict[str, Any]],
    mark_active: bool = True,
) -> dict[str, Any]:
    now_s = utc_iso()
    inserted = 0
    with _lock, _connect() as conn:
        if mark_active:
            conn.execute(
                "UPDATE feeds SET is_active = 0 WHERE feed_type = ? AND feed_path != ?",
                (feed_type, feed_path),
            )
        conn.execute(
            """
            INSERT INTO feeds (feed_type, feed_path, source_name, file_date, raw_url, is_active, pulled_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed_type, feed_path) DO UPDATE SET
                source_name = excluded.source_name,
                is_active = CASE WHEN excluded.is_active = 1 THEN 1 ELSE feeds.is_active END,
                pulled_at = excluded.pulled_at,
                raw_url = excluded.raw_url
            """,
            (feed_type, feed_path, source_name, file_date, raw_url, 1 if mark_active else 0, now_s),
        )
        for idx, item in enumerate(items, start=1):
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO iocs (
                    feed_type, feed_path, source_name, file_date, seq_index,
                    ioc, ioc_type, group_key, c2_tag, scan_status,
                    country_code, open_ports_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    feed_type,
                    feed_path,
                    source_name,
                    file_date,
                    idx,
                    item["ioc"],
                    item["ioc_type"],
                    item["group_key"],
                    item.get("c2_tag", ""),
                    item.get("fallback_country", ""),
                    json.dumps(item.get("fallback_ports", [])),
                ),
            )
            if cur.rowcount == 1:
                inserted += 1
            elif item.get("c2_tag"):
                conn.execute(
                    """
                    UPDATE iocs SET c2_tag = ?, source_name = ?
                    WHERE feed_type = ? AND feed_path = ? AND ioc = ? AND c2_tag = ''
                    """,
                    (item["c2_tag"], source_name, feed_type, feed_path, item["ioc"]),
                )
        _recompute_feed_counts_conn(conn, feed_type, feed_path)
    return {
        "feed_type": feed_type,
        "feed_path": feed_path,
        "source_name": source_name,
        "file_date": file_date,
        "inserted": inserted,
        "parsed": len(items),
    }


def _recompute_feed_counts_conn(conn: sqlite3.Connection, feed_type: str, feed_path: str) -> None:
    if feed_type == "manual":
        return
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_cnt,
            SUM(CASE WHEN scan_status = 'scanned' THEN 1 ELSE 0 END) AS scanned_cnt,
            SUM(CASE WHEN scan_status = 'scanned' AND priority = 'Critical' THEN 1 ELSE 0 END) AS crit_cnt,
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
        SET total_count = ?, scanned_count = ?, critical_count = ?,
            high_count = ?, medium_count = ?, low_count = ?
        WHERE feed_type = ? AND feed_path = ?
        """,
        (
            row["total_cnt"] or 0,
            row["scanned_cnt"] or 0,
            row["crit_cnt"] or 0,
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


def find_feed_sightings(ioc: str) -> list[dict[str, Any]]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            """
            SELECT i.source_name, i.feed_path, i.file_date, i.c2_tag, f.pulled_at
            FROM iocs i
            LEFT JOIN feeds f ON i.feed_type = f.feed_type AND i.feed_path = f.feed_path
            WHERE i.ioc = ? AND i.feed_type != 'manual'
            ORDER BY i.file_date DESC, i.id DESC
            LIMIT 6
            """,
            (ioc,),
        ).fetchall()
        return [dict(r) for r in rows]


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
                SELECT i.*, f.pulled_at AS feed_imported_at
                FROM iocs i
                LEFT JOIN feeds f ON i.feed_type = f.feed_type AND i.feed_path = f.feed_path
                WHERE i.scan_status = 'pending' AND i.ioc_type != 'hash'
                ORDER BY i.file_date DESC, i.id ASC LIMIT 1
                """
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT i.*, f.pulled_at AS feed_imported_at
                FROM iocs i
                LEFT JOIN feeds f ON i.feed_type = f.feed_type AND i.feed_path = f.feed_path
                WHERE i.scan_status = 'pending'
                ORDER BY i.file_date DESC, i.id ASC LIMIT 1
                """
            ).fetchone()
        return dict(row) if row else None


def update_scanned_ioc(row_id: int, feed_type: str, feed_path: str, result: dict[str, Any]) -> None:
    now_s = utc_iso()
    meta = result.get("meta") or {}
    with _lock, _connect() as conn:
        existing = conn.execute(
            "SELECT country_code, open_ports_json, c2_tag FROM iocs WHERE id = ?",
            (row_id,),
        ).fetchone()
        cc = (result.get("country_code") or (existing["country_code"] if existing else "") or "").upper()
        ports = result.get("open_ports")
        if not ports and existing:
            ports = _jload(existing["open_ports_json"], [])
        c2_tag = result.get("c2_tag") or (existing["c2_tag"] if existing else "") or ""

        conn.execute(
            """
            UPDATE iocs SET
                scan_status = 'scanned',
                risk = ?,
                priority = ?,
                score_100 = ?,
                flag_count = ?,
                valid_scan = ?,
                engines_json = ?,
                meta_json = ?,
                cache_hit = ?,
                cached_from = ?,
                country_code = ?,
                region = ?,
                city = ?,
                lat = ?,
                lon = ?,
                open_ports_json = ?,
                vulns_json = ?,
                c2_tag = ?,
                scanned_at = ?
            WHERE id = ?
            """,
            (
                result["risk"],
                result.get("priority", result["risk"]),
                int(meta.get("score_100", 0)),
                int(result["flag_count"]),
                1 if result.get("valid_scan", True) else 0,
                json.dumps(result.get("engines", [])),
                json.dumps(meta),
                1 if result.get("cache_hit") else 0,
                result.get("cached_from"),
                cc,
                result.get("region") or "",
                result.get("city") or "",
                result.get("lat"),
                result.get("lon"),
                json.dumps(ports or []),
                json.dumps(result.get("vulns") or []),
                c2_tag,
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
    meta = result.get("meta") or {}
    c2_tag = result.get("c2_tag") or ""
    with _lock, _connect() as conn:
        conn.execute(
            """
            INSERT INTO iocs (
                feed_type, feed_path, source_name, file_date, seq_index,
                ioc, ioc_type, group_key, c2_tag, scan_status,
                risk, priority, score_100, flag_count, valid_scan,
                engines_json, meta_json, cache_hit, cached_from,
                country_code, region, city, lat, lon,
                open_ports_json, vulns_json, note, scanned_at
            )
            VALUES ('manual', 'manual', 'Manual Scan', ?, 0, ?, ?, ?, ?, 'scanned',
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed_type, feed_path, ioc) DO UPDATE SET
                file_date = excluded.file_date,
                c2_tag = excluded.c2_tag,
                risk = excluded.risk,
                priority = excluded.priority,
                score_100 = excluded.score_100,
                flag_count = excluded.flag_count,
                valid_scan = excluded.valid_scan,
                engines_json = excluded.engines_json,
                meta_json = excluded.meta_json,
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
                c2_tag,
                result["risk"],
                result.get("priority", result["risk"]),
                int(meta.get("score_100", 0)),
                int(result["flag_count"]),
                1 if result.get("valid_scan", True) else 0,
                json.dumps(result.get("engines", [])),
                json.dumps(meta),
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
        row = conn.execute(
            "SELECT * FROM iocs WHERE feed_type = 'manual' AND feed_path = 'manual' AND ioc = ?",
            (ioc,),
        ).fetchone()
    hydrated = _hydrate_row(row)
    sightings = meta.get("feed_sightings") or []
    hydrated["feed_imported_at"] = sightings[0].get("pulled_at") if sightings else None
    return hydrated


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


def get_ioc_by_id(row_id: int) -> dict[str, Any] | None:
    with _lock, _connect() as conn:
        row = conn.execute(
            """
            SELECT i.*, f.pulled_at AS feed_imported_at
            FROM iocs i
            LEFT JOIN feeds f ON i.feed_type = f.feed_type AND i.feed_path = f.feed_path
            WHERE i.id = ?
            """,
            (row_id,),
        ).fetchone()
        return _hydrate_row(row) if row else None


def get_overview_data(
    feed_type: str = "ip",
    days: int = 7,
    month: str | None = None,
    date_filter: str | None = None,
) -> dict[str, Any]:
    target_month = month or utc_now().strftime("%Y-%m")
    with _lock, _connect() as conn:
        # Global KPI counts across all pulled feeds
        totals_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_rows,
                COUNT(DISTINCT ioc) AS unique_all,
                COUNT(DISTINCT CASE WHEN ioc_type = 'ip' THEN ioc END) AS ip_cnt,
                COUNT(DISTINCT CASE WHEN ioc_type = 'domain' THEN ioc END) AS domain_cnt,
                COUNT(DISTINCT CASE WHEN ioc_type = 'hash' THEN ioc END) AS hash_cnt,
                MAX(scanned_at) AS last_scanned
            FROM iocs
            WHERE feed_type != 'manual'
            """
        ).fetchone()
        feeds_count = int(conn.execute("SELECT COUNT(*) AS cnt FROM feeds").fetchone()["cnt"] or 0)

        # Build Repeat IPs time series ("Seen the day before")
        series_type = feed_type if feed_type in ("ip", "domain", "hash") else "ip"
        pair_rows = conn.execute(
            """
            SELECT DISTINCT file_date, ioc
            FROM iocs
            WHERE feed_type = ? AND file_date != ''
            ORDER BY file_date ASC
            """,
            (series_type,),
        ).fetchall()
        by_date: dict[str, set[str]] = {}
        for r in pair_rows:
            by_date.setdefault(r["file_date"], set()).add(r["ioc"])
        seen_prev: set[str] = set()
        series_all: list[dict[str, Any]] = []
        for dt in sorted(by_date.keys()):
            day_set = by_date[dt]
            repeats = len(day_set & seen_prev)
            series_all.append({"file_date": dt, "total": len(day_set), "repeats": repeats})
            seen_prev |= day_set
        repeat_series = series_all[-max(1, min(days, 30)):]

        # Filtered scope for countries, C2 tags, markers
        scope_clauses = ["feed_type != 'manual'"]
        scope_params: list[Any] = []
        if feed_type in ("ip", "domain", "hash"):
            scope_clauses.append("feed_type = ?")
            scope_params.append(feed_type)
        if date_filter:
            scope_clauses.append("file_date = ?")
            scope_params.append(date_filter)
        elif days and days > 0 and not date_filter:
            cutoff_date = (utc_now() - timedelta(days=days - 1)).strftime("%Y-%m-%d")
            scope_clauses.append("file_date >= ?")
            scope_params.append(cutoff_date)
        scope_sql = " AND ".join(scope_clauses)

        c_rows = conn.execute(
            f"""
            SELECT country_code, COUNT(*) AS total,
                   SUM(CASE WHEN priority='Critical' THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN risk='High' THEN 1 ELSE 0 END) AS high
            FROM iocs
            WHERE {scope_sql} AND country_code != ''
            GROUP BY country_code
            ORDER BY total DESC, high DESC, country_code ASC
            LIMIT 10
            """,
            scope_params,
        ).fetchall()

        t_rows = conn.execute(
            f"""
            SELECT c2_tag AS tag, COUNT(*) AS total
            FROM iocs
            WHERE {scope_sql} AND c2_tag != ''
            GROUP BY c2_tag
            ORDER BY total DESC, c2_tag ASC
            LIMIT 10
            """,
            scope_params,
        ).fetchall()

        m_rows = conn.execute(
            f"""
            SELECT id, ioc, ioc_type, risk, priority, score_100, flag_count,
                   c2_tag, country_code, region, city, lat, lon
            FROM iocs
            WHERE {scope_sql} AND lat IS NOT NULL AND lon IS NOT NULL
            ORDER BY
                CASE priority WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
                id DESC
            LIMIT 300
            """,
            scope_params,
        ).fetchall()

        cal_rows = conn.execute(
            """
            SELECT file_date, COUNT(*) AS total,
                   SUM(CASE WHEN priority='Critical' OR risk='High' THEN 1 ELSE 0 END) AS high_cnt
            FROM iocs
            WHERE feed_type != 'manual' AND file_date LIKE ?
            GROUP BY file_date
            """,
            (f"{target_month}-%",),
        ).fetchall()
        calendar_days = {
            r["file_date"]: {"total": int(r["total"] or 0), "high": int(r["high_cnt"] or 0)}
            for r in cal_rows
        }

        return {
            "totals": {
                "all_indicators": int(totals_row["unique_all"] or 0),
                "total_rows": int(totals_row["total_rows"] or 0),
                "ip_count": int(totals_row["ip_cnt"] or 0),
                "domain_count": int(totals_row["domain_cnt"] or 0),
                "hash_count": int(totals_row["hash_cnt"] or 0),
                "feeds_count": feeds_count,
                "last_scanned": totals_row["last_scanned"],
            },
            "repeat_series": repeat_series,
            "top_countries": [dict(r) for r in c_rows],
            "top_c2_tags": [dict(r) for r in t_rows],
            "markers": [dict(r) for r in m_rows],
            "calendar_days": calendar_days,
            "month": target_month,
        }


def _resolve_feed_path(conn: sqlite3.Connection, feed_type: str, feed_path: str | None) -> str | None:
    if feed_path:
        return feed_path
    row = conn.execute(
        "SELECT feed_path FROM feeds WHERE feed_type = ? AND is_active = 1 ORDER BY pulled_at DESC LIMIT 1",
        (feed_type,),
    ).fetchone()
    return row["feed_path"] if row else None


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
    feed_type: str | None = None,
    feed_path: str | None = None,
    risk: str | None = None,
    priority: str | None = None,
    date_filter: str | None = None,
    days: int | None = None,
    q: str | None = None,
    scan_status: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    with _lock, _connect() as conn:
        clauses = ["1=1"]
        params: list[Any] = []
        if feed_type and feed_type != "all":
            clauses.append("i.feed_type = ?")
            params.append(feed_type)
        if feed_path:
            clauses.append("i.feed_path = ?")
            params.append(feed_path)
        if risk and risk in ("High", "Medium", "Low"):
            clauses.append("i.scan_status = 'scanned' AND i.risk = ?")
            params.append(risk)
        if priority and priority in ("Critical", "High", "Medium", "Low", "Unknown"):
            clauses.append("i.priority = ?")
            params.append(priority)
        if scan_status in ("pending", "scanned"):
            clauses.append("i.scan_status = ?")
            params.append(scan_status)
        if date_filter:
            clauses.append("i.file_date = ?")
            params.append(date_filter)
        elif days and days > 0:
            cutoff_date = (utc_now() - timedelta(days=days - 1)).strftime("%Y-%m-%d")
            clauses.append("i.file_date >= ?")
            params.append(cutoff_date)
        if q and q.strip():
            like = f"%{q.strip()}%"
            clauses.append("(i.ioc LIKE ? OR i.c2_tag LIKE ? OR i.country_code LIKE ? OR i.source_name LIKE ?)")
            params.extend([like, like, like, like])

        where_sql = " AND ".join(clauses)
        total = int(
            conn.execute(f"SELECT COUNT(*) AS cnt FROM iocs i WHERE {where_sql}", params).fetchone()["cnt"] or 0
        )

        lim = max(1, min(limit, 500))
        off = max(0, offset)
        rows = conn.execute(
            f"""
            SELECT i.*, f.pulled_at AS feed_imported_at
            FROM iocs i
            LEFT JOIN feeds f ON i.feed_type = f.feed_type AND i.feed_path = f.feed_path
            WHERE {where_sql}
            ORDER BY
                i.file_date DESC,
                CASE i.priority WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END,
                i.score_100 DESC,
                i.id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, lim, off],
        ).fetchall()
        return {"items": [_hydrate_row(r) for r in rows], "total": total}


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
            "SELECT ts, tag, message FROM events ORDER BY id DESC LIMIT 50"
        ).fetchall()
        latest = conn.execute(
            """
            SELECT i.*, f.pulled_at AS feed_imported_at
            FROM iocs i
            LEFT JOIN feeds f ON i.feed_type = f.feed_type AND i.feed_path = f.feed_path
            WHERE i.scan_status = 'scanned' AND i.feed_type != 'manual'
            ORDER BY i.scanned_at DESC LIMIT 15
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
            "latest": [_hydrate_row(x) for x in latest],
            "hashes_today_utc": count_hashes_scanned_today_utc(),
        }