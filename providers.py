import asyncio
import ipaddress
import os
import socket
import threading
import time
from collections import deque
from typing import Any

import httpx

HTTP_TIMEOUT = 15.0


class SingleKeyRateLimiter:
    """Thread-safe sliding window (4 req / 60s) with 65s 429 cooldown."""

    def __init__(self, max_calls: int = 4, period: float = 60.0) -> None:
        self.max_calls = max_calls
        self.period = period
        self._calls: deque[float] = deque()
        self._cooldown_until = 0.0
        self._lock = threading.Lock()

    async def wait(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                if now < self._cooldown_until:
                    sleep_for = self._cooldown_until - now
                else:
                    while self._calls and (now - self._calls[0]) >= self.period:
                        self._calls.popleft()
                    if len(self._calls) < self.max_calls:
                        self._calls.append(now)
                        return
                    sleep_for = self.period - (now - self._calls[0]) + 0.1
            await asyncio.sleep(min(max(sleep_for, 0.1), 65.0))

    def trigger_cooldown(self, seconds: float = 65.0) -> None:
        with self._lock:
            self._cooldown_until = max(self._cooldown_until, time.monotonic() + seconds)


_vt_limiter = SingleKeyRateLimiter(max_calls=4, period=60.0)
_ipapi_lock = threading.Lock()
_ipapi_pause_until = 0.0


def _resolve_domain_sync(domain: str) -> str | None:
    try:
        infos = socket.getaddrinfo(domain, None)
        v4 = [info[4][0] for info in infos if info[0] == socket.AF_INET]
        return v4[0] if v4 else (infos[0][4][0] if infos else None)
    except OSError:
        return None


async def _check_abuseipdb(client: httpx.AsyncClient, ioc: str) -> dict[str, Any]:
    key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        return {"source": "AbuseIPDB", "status": "Unavailable", "flagged": False, "detail": "Missing ABUSEIPDB_API_KEY"}
    try:
        resp = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ioc, "maxAgeInDays": "30"},
        )
        if resp.status_code == 429:
            return {"source": "AbuseIPDB", "status": "Unavailable", "flagged": False, "detail": "Rate limit (HTTP 429)"}
        if resp.status_code in (401, 403):
            return {"source": "AbuseIPDB", "status": "Unavailable", "flagged": False, "detail": f"Key rejected (HTTP {resp.status_code})"}
        resp.raise_for_status()
        score = int(resp.json().get("data", {}).get("abuseConfidenceScore", 0))
        flagged = score >= 25
        return {
            "source": "AbuseIPDB",
            "status": "Flagged" if flagged else "No record",
            "flagged": flagged,
            "detail": f"Abuse confidence: {score}% (threshold >= 25%)",
        }
    except Exception as exc:
        return {"source": "AbuseIPDB", "status": "Unavailable", "flagged": False, "detail": f"Error: {type(exc).__name__}"}


async def _check_otx(client: httpx.AsyncClient, ioc: str, ioc_type: str) -> dict[str, Any]:
    key = os.getenv("OTX_API_KEY", "").strip()
    if not key:
        return {"source": "AlienVault OTX", "status": "Unavailable", "flagged": False, "detail": "Missing OTX_API_KEY"}
    if ioc_type == "ip":
        ver = "IPv6" if ipaddress.ip_address(ioc).version == 6 else "IPv4"
        url = f"https://otx.alienvault.com/api/v1/indicators/{ver}/{ioc}/general"
    elif ioc_type == "domain":
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc}/general"
    else:
        url = f"https://otx.alienvault.com/api/v1/indicators/file/{ioc}/general"
    try:
        resp = await client.get(url, headers={"X-OTX-API-KEY": key})
        if resp.status_code == 429:
            return {"source": "AlienVault OTX", "status": "Unavailable", "flagged": False, "detail": "Rate limit (HTTP 429)"}
        if resp.status_code in (401, 403):
            return {"source": "AlienVault OTX", "status": "Unavailable", "flagged": False, "detail": f"Key rejected (HTTP {resp.status_code})"}
        if resp.status_code == 404:
            return {"source": "AlienVault OTX", "status": "No record", "flagged": False, "detail": "0 threat pulses."}
        resp.raise_for_status()
        count = int(resp.json().get("pulse_info", {}).get("count", 0))
        flagged = count >= 1
        return {
            "source": "AlienVault OTX",
            "status": "Flagged" if flagged else "No record",
            "flagged": flagged,
            "detail": f"{count} threat pulse(s).",
        }
    except Exception as exc:
        return {"source": "AlienVault OTX", "status": "Unavailable", "flagged": False, "detail": f"Error: {type(exc).__name__}"}


async def _check_threatfox(client: httpx.AsyncClient, ioc: str, ioc_type: str) -> dict[str, Any]:
    key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        return {"source": "ThreatFox", "status": "Unavailable", "flagged": False, "detail": "Missing ABUSECH_AUTH_KEY"}
    payload = (
        {"query": "search_hash", "hash": ioc}
        if ioc_type == "hash"
        else {"query": "search_ioc", "search_term": ioc, "exact_match": True}
    )
    try:
        resp = await client.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": key},
            json=payload,
        )
        if resp.status_code in (401, 403):
            return {"source": "ThreatFox", "status": "Unavailable", "flagged": False, "detail": f"Key rejected (HTTP {resp.status_code})"}
        if resp.status_code == 429:
            return {"source": "ThreatFox", "status": "Unavailable", "flagged": False, "detail": "Rate limit (HTTP 429)"}
        resp.raise_for_status()
        body = resp.json()
        qstatus = body.get("query_status", "")
        if qstatus == "ok" and body.get("data"):
            rows = body["data"]
            top = rows[0] if isinstance(rows, list) else {}
            malware = top.get("malware_printable") or top.get("malware") or "Active IOC"
            return {
                "source": "ThreatFox",
                "status": "Flagged",
                "flagged": True,
                "detail": f"{len(rows)} active match(es) ({malware}).",
            }
        if qstatus == "no_result":
            return {"source": "ThreatFox", "status": "No record", "flagged": False, "detail": "No active IOC match."}
        return {"source": "ThreatFox", "status": "No record", "flagged": False, "detail": f"Status: {qstatus or 'empty'}"}
    except Exception as exc:
        return {"source": "ThreatFox", "status": "Unavailable", "flagged": False, "detail": f"Error: {type(exc).__name__}"}


async def _check_safebrowsing(client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not key:
        return {"source": "Google Safe Browsing", "status": "Unavailable", "flagged": False, "detail": "Missing GOOGLE_SAFE_BROWSING_API_KEY"}
    body = {
        "client": {"clientId": "threat-intelligence-checker", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"http://{domain}/"}, {"url": f"https://{domain}/"}],
        },
    }
    try:
        resp = await client.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
            json=body,
        )
        if resp.status_code == 429:
            return {"source": "Google Safe Browsing", "status": "Unavailable", "flagged": False, "detail": "Rate limit (HTTP 429)"}
        if resp.status_code in (400, 401, 403):
            return {"source": "Google Safe Browsing", "status": "Unavailable", "flagged": False, "detail": f"Key/request rejected (HTTP {resp.status_code})"}
        resp.raise_for_status()
        matches = resp.json().get("matches", [])
        if matches:
            types = sorted({m.get("threatType", "THREAT") for m in matches})
            return {"source": "Google Safe Browsing", "status": "Flagged", "flagged": True, "detail": f"Matched: {', '.join(types)}"}
        return {"source": "Google Safe Browsing", "status": "No record", "flagged": False, "detail": "No Safe Browsing match."}
    except Exception as exc:
        return {"source": "Google Safe Browsing", "status": "Unavailable", "flagged": False, "detail": f"Error: {type(exc).__name__}"}


async def _check_virustotal(client: httpx.AsyncClient, ioc: str, ioc_type: str) -> dict[str, Any]:
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        return {"source": "VirusTotal", "status": "Unavailable", "flagged": False, "detail": "Missing VIRUSTOTAL_API_KEY"}
    if ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    else:
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"

    await _vt_limiter.wait()
    try:
        resp = await client.get(url, headers={"x-apikey": key})
        if resp.status_code == 429:
            _vt_limiter.trigger_cooldown(65.0)
            return {"source": "VirusTotal", "status": "Unavailable", "flagged": False, "detail": "Rate limit reached (cooldown 65s)."}
        if resp.status_code == 404:
            return {"source": "VirusTotal", "status": "No record", "flagged": False, "detail": "Not found in VirusTotal."}
        if resp.status_code in (401, 403):
            return {"source": "VirusTotal", "status": "Unavailable", "flagged": False, "detail": f"Key rejected (HTTP {resp.status_code})"}
        resp.raise_for_status()
        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        harm = int(stats.get("harmless", 0))
        undet = int(stats.get("undetected", 0))
        flagged = mal >= 1
        return {
            "source": "VirusTotal",
            "status": "Flagged" if flagged else "No record",
            "flagged": flagged,
            "detail": f"{mal} malicious, {susp} suspicious ({harm} harmless, {undet} undetected).",
        }
    except Exception as exc:
        return {"source": "VirusTotal", "status": "Unavailable", "flagged": False, "detail": f"Error: {type(exc).__name__}"}


async def _lookup_geo(client: httpx.AsyncClient, target_ip: str | None) -> dict[str, Any]:
    global _ipapi_pause_until
    empty = {"country_code": "", "region": "", "city": "", "lat": None, "lon": None}
    if not target_ip:
        return empty
    with _ipapi_lock:
        if time.monotonic() < _ipapi_pause_until:
            return empty
    try:
        resp = await client.get(
            f"http://ip-api.com/json/{target_ip}",
            params={"fields": "status,countryCode,regionName,city,lat,lon"},
        )
        if resp.headers.get("X-Rl") == "0":
            ttl = float(resp.headers.get("X-Ttl", "60"))
            with _ipapi_lock:
                _ipapi_pause_until = time.monotonic() + min(max(ttl, 5.0), 65.0)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                return {
                    "country_code": (data.get("countryCode") or "").upper(),
                    "region": data.get("regionName") or "",
                    "city": data.get("city") or "",
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                }
    except Exception:
        pass
    return empty


async def _check_internetdb(client: httpx.AsyncClient, target_ip: str | None) -> dict[str, Any]:
    if not target_ip:
        return {"open_ports": [], "vulns": []}
    try:
        resp = await client.get(f"https://internetdb.shodan.io/{target_ip}")
        if resp.status_code == 200:
            body = resp.json()
            return {"open_ports": body.get("ports") or [], "vulns": body.get("vulns") or []}
    except Exception:
        pass
    return {"open_ports": [], "vulns": []}


async def run_consensus_scan(ioc: str, ioc_type: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        target_ip = ioc if ioc_type == "ip" else None
        if ioc_type == "domain":
            target_ip = await asyncio.to_thread(_resolve_domain_sync, ioc)

        tasks = []
        if ioc_type == "ip":
            tasks = [
                _check_abuseipdb(client, ioc),
                _check_otx(client, ioc, "ip"),
                _check_threatfox(client, ioc, "ip"),
            ]
        elif ioc_type == "domain":
            tasks = [
                _check_otx(client, ioc, "domain"),
                _check_threatfox(client, ioc, "domain"),
                _check_safebrowsing(client, ioc),
            ]
        else:
            tasks = [
                _check_otx(client, ioc, "hash"),
                _check_threatfox(client, ioc, "hash"),
            ]

        fast_results = await asyncio.gather(*tasks, _lookup_geo(client, target_ip), _check_internetdb(client, target_ip))
        engines: list[dict[str, Any]] = list(fast_results[:-2])
        geo = fast_results[-2]
        ports_info = fast_results[-1]

        other_flags = sum(1 for e in engines if e["flagged"])
        if other_flags >= 3:
            engines.append({
                "source": "VirusTotal",
                "status": "Skipped",
                "flagged": False,
                "detail": "Short-circuited: already guaranteed High risk (3+ flags).",
            })
        else:
            vt_res = await _check_virustotal(client, ioc, ioc_type)
            engines.append(vt_res)

        flag_count = sum(1 for e in engines if e["flagged"])
        valid_scan = any(e["status"] in ("Flagged", "No record", "Skipped") for e in engines)
        if flag_count >= 3:
            risk = "High"
        elif flag_count == 2:
            risk = "Medium"
        else:
            risk = "Low"

        return {
            "risk": risk,
            "flag_count": flag_count,
            "valid_scan": valid_scan,
            "engines": engines,
            "cache_hit": False,
            "cached_from": None,
            "country_code": geo["country_code"],
            "region": geo["region"],
            "city": geo["city"],
            "lat": geo["lat"],
            "lon": geo["lon"],
            "open_ports": ports_info["open_ports"],
            "vulns": ports_info["vulns"],
        }