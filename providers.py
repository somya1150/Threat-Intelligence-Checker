import asyncio
import ipaddress
import os
import re
import socket
from datetime import datetime
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv

load_dotenv()

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
HTTP_TIMEOUT = 15.0


def _validate_public_ip(candidate: str) -> str | None:
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if not ip_obj.is_global:
        raise ValueError(
            "Private, local, loopback, or reserved IP addresses are not sent to external lookup services."
        )
    return str(ip_obj)


def classify_indicator(raw: str) -> dict:
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError("Enter a domain, URL, public IP address, or SHA-256 hash.")

    note = None
    target = cleaned

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if not parsed.hostname:
            raise ValueError("Could not extract a hostname from that URL.")
        target = parsed.hostname.strip(".").lower()
        note = f"Only the hostname ({target}) was checked. The full webpage path was not scanned."
    elif "/" in cleaned:
        parsed = urlparse(f"http://{cleaned}")
        if not parsed.hostname:
            raise ValueError("Could not extract a hostname from that input.")
        target = parsed.hostname.strip(".").lower()
        note = f"Only the hostname ({target}) was checked. The full webpage path was not scanned."

    public_ip = _validate_public_ip(target)
    if public_ip is not None:
        return {"value": public_ip, "type": "ip", "note": note}

    if SHA256_RE.fullmatch(target):
        return {"value": target.lower(), "type": "hash", "note": None}

    normalized_domain = target.strip(".").lower()
    if DOMAIN_RE.fullmatch(normalized_domain):
        return {"value": normalized_domain, "type": "domain", "note": note}

    raise ValueError(
        "Invalid input. Enter a public IP, domain, URL, or 64-character SHA-256 hash."
    )


async def _check_virustotal(
    client: httpx.AsyncClient, value: str, ioc_type: str
) -> dict:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {
            "source": "VirusTotal",
            "status": "Unavailable",
            "score": 0,
            "detail": "VIRUSTOTAL_API_KEY is not set in .env.",
        }

    path_map = {
        "ip": f"ip_addresses/{value}",
        "domain": f"domains/{value}",
        "hash": f"files/{value}",
    }
    url = f"https://www.virustotal.com/api/v3/{path_map[ioc_type]}"

    try:
        resp = await client.get(url, headers={"x-apikey": api_key})
    except httpx.HTTPError as exc:
        return {
            "source": "VirusTotal",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Request failed: {exc.__class__.__name__}",
        }

    if resp.status_code == 404:
        return {
            "source": "VirusTotal",
            "status": "No record",
            "score": 0,
            "detail": "Not found in VirusTotal.",
        }
    if resp.status_code in (401, 403):
        return {
            "source": "VirusTotal",
            "status": "Unavailable",
            "score": 0,
            "detail": f"API key rejected (HTTP {resp.status_code}).",
        }
    if resp.status_code == 429:
        return {
            "source": "VirusTotal",
            "status": "Unavailable",
            "score": 0,
            "detail": "Rate limit reached (HTTP 429).",
        }
    if resp.status_code != 200:
        return {
            "source": "VirusTotal",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Unexpected response (HTTP {resp.status_code}).",
        }

    stats = (
        resp.json()
        .get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    if malicious > 0 or suspicious > 0:
        return {
            "source": "VirusTotal",
            "status": "Flagged",
            "score": malicious + suspicious,
            "detail": f"{malicious} malicious, {suspicious} suspicious ({harmless} harmless, {undetected} undetected).",
        }
    return {
        "source": "VirusTotal",
        "status": "No record",
        "score": 0,
        "detail": f"0 detections ({harmless} harmless, {undetected} undetected).",
    }


async def _check_threatfox(client: httpx.AsyncClient, value: str) -> dict:
    auth_key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not auth_key:
        return {
            "source": "ThreatFox",
            "status": "Unavailable",
            "score": 0,
            "detail": "ABUSECH_AUTH_KEY is not set in .env.",
        }

    try:
        resp = await client.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": auth_key},
            json={"query": "search_ioc", "search_term": value},
        )
    except httpx.HTTPError as exc:
        return {
            "source": "ThreatFox",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Request failed: {exc.__class__.__name__}",
        }

    if resp.status_code in (401, 403):
        return {
            "source": "ThreatFox",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Auth key rejected (HTTP {resp.status_code}).",
        }
    if resp.status_code != 200:
        return {
            "source": "ThreatFox",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Unexpected response (HTTP {resp.status_code}).",
        }

    body = resp.json()
    status = body.get("query_status")
    rows = body.get("data") or []

    if status == "ok" and isinstance(rows, list) and rows:
        first = rows[0]
        malware = first.get("malware_printable") or first.get("malware") or "Unknown malware"
        threat_type = first.get("threat_type") or "IOC"
        return {
            "source": "ThreatFox",
            "status": "Flagged",
            "score": min(len(rows), 10),
            "detail": f"{len(rows)} match(es) — {malware} ({threat_type}).",
        }
    if status == "no_result":
        return {
            "source": "ThreatFox",
            "status": "No record",
            "score": 0,
            "detail": "No matching IOC found.",
        }
    return {
        "source": "ThreatFox",
        "status": "Unknown",
        "score": 0,
        "detail": f"Response status: {status}",
    }


async def _check_malwarebazaar(client: httpx.AsyncClient, file_hash: str) -> dict:
    auth_key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not auth_key:
        return {
            "source": "MalwareBazaar",
            "status": "Unavailable",
            "score": 0,
            "detail": "ABUSECH_AUTH_KEY is not set in .env.",
        }

    try:
        resp = await client.post(
            "https://mb-api.abuse.ch/api/v1/",
            headers={"Auth-Key": auth_key},
            data={"query": "get_info", "hash": file_hash},
        )
    except httpx.HTTPError as exc:
        return {
            "source": "MalwareBazaar",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Request failed: {exc.__class__.__name__}",
        }

    if resp.status_code in (401, 403):
        return {
            "source": "MalwareBazaar",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Auth key rejected (HTTP {resp.status_code}).",
        }
    if resp.status_code != 200:
        return {
            "source": "MalwareBazaar",
            "status": "Unavailable",
            "score": 0,
            "detail": f"Unexpected response (HTTP {resp.status_code}).",
        }

    body = resp.json()
    status = body.get("query_status")
    rows = body.get("data") or []

    if status == "ok" and isinstance(rows, list) and rows:
        first = rows[0]
        signature = first.get("signature") or first.get("file_name") or "Known sample"
        return {
            "source": "MalwareBazaar",
            "status": "Flagged",
            "score": 1,
            "detail": f"Hash matched MalwareBazaar ({signature}).",
        }
    if status == "hash_not_found":
        return {
            "source": "MalwareBazaar",
            "status": "No record",
            "score": 0,
            "detail": "Hash not found in MalwareBazaar.",
        }
    return {
        "source": "MalwareBazaar",
        "status": "Unknown",
        "score": 0,
        "detail": f"Response status: {status}",
    }


def _resolve_domain_sync(domain: str) -> str | None:
    try:
        infos = socket.getaddrinfo(domain, None)
    except OSError:
        return None
    for entry in infos:
        addr = entry[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip_obj.is_global:
            return str(ip_obj)
    return None


async def _lookup_geo(
    client: httpx.AsyncClient, target_ip: str | None
) -> dict:
    empty = {
        "ip": target_ip,
        "country_code": None,
        "city": None,
        "region": None,
        "org": None,
    }
    if not target_ip:
        return empty

    token = os.getenv("IPINFO_TOKEN", "").strip()
    params = {"token": token} if token else {}

    try:
        resp = await client.get(
            f"https://ipinfo.io/{target_ip}/json",
            params=params,
        )
    except httpx.HTTPError:
        return empty

    if resp.status_code != 200:
        return empty

    try:
        body = resp.json()
    except ValueError:
        return empty

    if body.get("bogon"):
        return empty

    country = (body.get("country") or "").strip().upper() or None
    return {
        "ip": target_ip,
        "country_code": country,
        "city": body.get("city") or None,
        "region": body.get("region") or None,
        "org": body.get("org") or None,
    }


async def _check_internetdb(
    client: httpx.AsyncClient, target_ip: str | None
) -> dict:
    empty = {
        "ip": target_ip,
        "ports": [],
        "vulns": [],
        "hostnames": [],
        "tags": [],
        "status": "No record",
    }
    if not target_ip:
        return empty

    try:
        resp = await client.get(f"https://internetdb.shodan.io/{target_ip}")
    except httpx.HTTPError:
        return {**empty, "status": "Unavailable"}

    if resp.status_code == 404:
        return empty
    if resp.status_code != 200:
        return {**empty, "status": "Unavailable"}

    try:
        body = resp.json()
    except ValueError:
        return {**empty, "status": "Unavailable"}

    ports = sorted(
        {
            int(p)
            for p in (body.get("ports") or [])
            if not isinstance(p, bool) and str(p).isdigit()
        }
    )
    vulns = [str(v) for v in (body.get("vulns") or [])]
    hostnames = [str(h) for h in (body.get("hostnames") or [])]
    tags = [str(t) for t in (body.get("tags") or [])]

    return {
        "ip": target_ip,
        "ports": ports,
        "vulns": vulns,
        "hostnames": hostnames,
        "tags": tags,
        "status": "OK",
    }


async def run_threat_check(raw_value: str) -> dict:
    parsed = classify_indicator(raw_value)
    value = parsed["value"]
    ioc_type = parsed["type"]

    if ioc_type == "ip":
        target_ip = value
    elif ioc_type == "domain":
        target_ip = await asyncio.to_thread(_resolve_domain_sync, value)
    else:
        target_ip = None

    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        if ioc_type in ("ip", "domain"):
            vt_res, tf_res, geo, ports_info = await asyncio.gather(
                _check_virustotal(client, value, ioc_type),
                _check_threatfox(client, value),
                _lookup_geo(client, target_ip),
                _check_internetdb(client, target_ip),
            )
            findings = [vt_res, tf_res]
        else:
            vt_res, mb_res = await asyncio.gather(
                _check_virustotal(client, value, ioc_type),
                _check_malwarebazaar(client, value),
            )
            findings = [vt_res, mb_res]
            geo = {
                "ip": None,
                "country_code": None,
                "city": None,
                "region": None,
                "org": None,
            }
            ports_info = {
                "ip": None,
                "ports": [],
                "vulns": [],
                "hostnames": [],
                "tags": [],
                "status": "N/A",
            }

    statuses = [item["status"] for item in findings]
    total_score = sum(int(item["score"]) for item in findings)

    if "Flagged" in statuses:
        overall_status = "Flagged"
    elif statuses and all(s == "Unavailable" for s in statuses):
        overall_status = "Unavailable"
    elif "Unknown" in statuses:
        overall_status = "Unknown"
    else:
        overall_status = "No record"

    now_local = datetime.now().astimezone()
    return {
        "value": value,
        "type": ioc_type,
        "note": parsed["note"],
        "overall_status": overall_status,
        "score": total_score,
        "findings": findings,
        "geo": geo,
        "ports_info": ports_info,
        "checked_at": now_local.isoformat(timespec="seconds"),
        "checked_date": now_local.strftime("%Y-%m-%d"),
    }