import csv
import io
import ipaddress
import os
import re
from typing import Any
from urllib.parse import urlparse

import httpx
import tldextract

EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

FEED_REPOS = {
    "ip": ("criminalip", "C2-Daily-Feed", "Criminal IP C2 Daily"),
    "domain": ("criminalip", "Daily-Mal-Phishing", "Criminal IP Phishing"),
    "hash": ("amitambekar510", "Malicious-Hash-Threat-List", "Malicious Hash List"),
}

DATE_CSV_RE = re.compile(r"(?:^|/)(\d{4}-\d{2}-\d{2})\.(?:csv|txt)$", re.IGNORECASE)
HASH_PART_RE = re.compile(r"(?:^|/)malicious_SHA256_hashes_([a-z]+)\.txt$", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _gh_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Threat-Intelligence-Checker/2.0",
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def normalize_ioc(raw_value: str) -> tuple[str, str, str | None]:
    val = (raw_value or "").strip().strip('"').strip("'")
    if not val:
        raise ValueError("Input cannot be empty.")

    if SHA256_RE.fullmatch(val):
        return val.lower(), "hash", None

    note = None
    candidate = val
    if "://" in val:
        parsed = urlparse(val)
        if not parsed.hostname:
            raise ValueError("Could not extract hostname from URL.")
        candidate = parsed.hostname
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            note = f"Only the hostname ({candidate}) was checked. Full URL path was not sent."
    elif "/" in val:
        parsed = urlparse(f"http://{val}")
        if not parsed.hostname:
            raise ValueError("Invalid URL or hostname.")
        candidate = parsed.hostname
        if parsed.path not in ("", "/"):
            note = f"Only the hostname ({candidate}) was checked. Full URL path was not sent."

    candidate = candidate.rstrip(".").lower()

    try:
        ip_obj = ipaddress.ip_address(candidate)
        if not ip_obj.is_global:
            raise ValueError("Private, loopback, or reserved IP addresses are blocked locally.")
        return str(ip_obj), "ip", note
    except ValueError as exc:
        if "blocked locally" in str(exc):
            raise

    if DOMAIN_RE.fullmatch(candidate):
        return candidate, "domain", note

    raise ValueError("Enter a valid public IP, domain, URL, or 64-character SHA-256 hash.")


def compute_group_key(ioc: str, ioc_type: str) -> str:
    if ioc_type == "ip":
        ip_obj = ipaddress.ip_address(ioc)
        if ip_obj.version == 4:
            return str(ipaddress.ip_network(f"{ioc}/24", strict=False))
        return str(ipaddress.ip_network(f"{ioc}/64", strict=False))
    if ioc_type == "domain":
        ext = EXTRACTOR(ioc)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
        return ioc.lower()
    return f"hash:{ioc.lower()}"


async def discover_feeds(client: httpx.AsyncClient, feed_type: str) -> list[dict[str, str]]:
    if feed_type not in FEED_REPOS:
        raise ValueError(f"Unsupported feed_type: {feed_type}")
    owner, repo, source_name = FEED_REPOS[feed_type]
    url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/main?recursive=1"
    resp = await client.get(url, headers=_gh_headers())
    resp.raise_for_status()
    tree = resp.json().get("tree", [])

    discovered: list[dict[str, str]] = []
    if feed_type in ("ip", "domain"):
        for item in tree:
            if item.get("type") != "blob":
                continue
            path = item.get("path", "")
            m = DATE_CSV_RE.search(path)
            if m:
                file_date = m.group(1)
                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/main/{path}"
                discovered.append({
                    "path": path,
                    "file_date": file_date,
                    "raw_url": raw_url,
                    "source_name": source_name,
                })
        discovered.sort(key=lambda x: (x["file_date"], x["path"]), reverse=True)
    else:
        for item in tree:
            if item.get("type") != "blob":
                continue
            path = item.get("path", "")
            m = HASH_PART_RE.search(path)
            if m:
                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/main/{path}"
                discovered.append({
                    "path": path,
                    "file_date": "",
                    "raw_url": raw_url,
                    "source_name": source_name,
                })
        discovered.sort(key=lambda x: x["path"], reverse=True)
    return discovered


def _parse_ports(raw: str) -> list[int]:
    ports: list[int] = []
    for num in re.findall(r"\d+", raw or ""):
        p = int(num)
        if 1 <= p <= 65535 and p not in ports:
            ports.append(p)
    return ports[:20]


def parse_feed_text(text: str, feed_type: str, limit: int) -> list[dict[str, Any]]:
    seen: set[str] = set()
    items: list[dict[str, Any]] = []

    if feed_type in ("ip", "domain"):
        rows = list(csv.reader(io.StringIO(text)))
        header_idx: dict[str, int] = {}
        start = 0
        if rows:
            lowered = [c.strip().lower() for c in rows[0]]
            if any(k in lowered for k in ("ip", "url", "domain", "host", "indicator", "country", "target c2")):
                header_idx = {name: i for i, name in enumerate(lowered)}
                start = 1

        for row in rows[start:]:
            if not row:
                continue
            raw_val = ""
            fb_country = ""
            fb_ports: list[int] = []
            fb_c2_tag = ""

            if header_idx:
                for key in ("ip", "url", "domain", "host", "indicator"):
                    if key in header_idx and header_idx[key] < len(row):
                        raw_val = row[header_idx[key]].strip()
                        if raw_val:
                            break
                for key in ("country", "country_code", "cc"):
                    if key in header_idx and header_idx[key] < len(row):
                        fb_country = row[header_idx[key]].strip().upper()[:2]
                        break
                for key in ("openports", "open_ports", "ports"):
                    if key in header_idx and header_idx[key] < len(row):
                        fb_ports = _parse_ports(row[header_idx[key]])
                        break
                for key in ("target c2", "target_c2", "c2_tag", "c2", "family", "malware", "tag", "category"):
                    if key in header_idx and header_idx[key] < len(row):
                        fb_c2_tag = row[header_idx[key]].strip()
                        if fb_c2_tag:
                            break
            else:
                raw_val = row[0].strip()

            if feed_type == "ip" and raw_val:
                m = IPV4_RE.search(raw_val)
                if m:
                    raw_val = m.group(0)

            try:
                ioc, ioc_type, _ = normalize_ioc(raw_val)
            except ValueError:
                continue

            if ioc_type != feed_type or ioc in seen:
                continue
            seen.add(ioc)
            items.append({
                "ioc": ioc,
                "ioc_type": ioc_type,
                "group_key": compute_group_key(ioc, ioc_type),
                "fallback_country": fb_country if len(fb_country) == 2 and fb_country.isalpha() else "",
                "fallback_ports": fb_ports,
                "c2_tag": fb_c2_tag,
            })
            if len(items) >= limit:
                break
    else:
        for line in reversed(text.splitlines()):
            m = SHA256_RE.search(line.strip())
            if not m:
                continue
            h = m.group(0).lower()
            if h in seen:
                continue
            seen.add(h)
            items.append({
                "ioc": h,
                "ioc_type": "hash",
                "group_key": compute_group_key(h, "hash"),
                "fallback_country": "",
                "fallback_ports": [],
                "c2_tag": "",
            })
            if len(items) >= limit:
                break

    return items