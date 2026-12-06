"""Automated vulnerability dataset collector for Windows 11, macOS, and Ubuntu.

Fetches raw records from CISA KEV, NVD API v2.0, Microsoft MSRC CVRF API,
Apple Security Releases, and Ubuntu Security Notices / archive package index,
storing all unmodified responses under ``data/raw/`` with rate-limit handling.
"""

from __future__ import annotations

import argparse
import gzip
import json
import lzma
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

ROOT_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT_DIR / "data" / "raw"
MSRC_DIR = RAW_DIR / "msrc"
APPLE_DIR = RAW_DIR / "apple"
NVD_DIR = RAW_DIR / "nvd"
NVD_PAGES_DIR = NVD_DIR / "pages_gz"

CISA_KEV_CSV_URL = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
CISA_KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MSRC_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
MSRC_CVRF_BASE_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf"
APPLE_RELEASES_URL = "https://support.apple.com/en-us/100100"
UBUNTU_NOTICES_URL = "https://ubuntu.com/security/notices.json"
UBUNTU_SOURCES_URLS = {
    "main": "https://archive.ubuntu.com/ubuntu/dists/resolute/main/source/Sources.xz",
    "restricted": "https://archive.ubuntu.com/ubuntu/dists/resolute/restricted/source/Sources.xz",
    "main_security": "https://archive.ubuntu.com/ubuntu/dists/resolute-security/main/source/Sources.xz",
    "main_updates": "https://archive.ubuntu.com/ubuntu/dists/resolute-updates/main/source/Sources.xz",
    "universe": "https://archive.ubuntu.com/ubuntu/dists/resolute/universe/source/Sources.xz",
}

OBSERVATION_WINDOWS = [
    ("2025-12-01T00:00:00.000", "2026-03-01T23:59:59.999"),
    ("2026-03-02T00:00:00.000", "2026-05-31T23:59:59.999"),
    ("2026-06-01T00:00:00.000", "2026-08-31T23:59:59.999"),
    ("2026-09-01T00:00:00.000", "2026-12-06T23:59:59.999"),
]

MSRC_MONTHS = [
    "2025-Dec", "2026-Jan", "2026-Feb", "2026-Mar",
    "2026-Apr", "2026-May", "2026-Jun", "2026-Jul",
    "2026-Aug", "2026-Sep", "2026-Oct", "2026-Nov", "2026-Dec",
]


def build_session() -> requests.Session:
    """Create a persistent HTTP session with retry/backoff handling."""
    session = requests.Session()
    retries = Retry(
        total=5,
        backoff_factor=2.0,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retries)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "SINTA4-OS-Security-Study/1.0"})
    return session


def ensure_dirs() -> None:
    """Create raw data subdirectories if missing."""
    for folder in (RAW_DIR, MSRC_DIR, APPLE_DIR, NVD_DIR, NVD_PAGES_DIR):
        folder.mkdir(parents=True, exist_ok=True)


def save_json(path: Path, payload: Any) -> None:
    """Persist JSON data cleanly with UTF-8 encoding."""
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def fetch_cisa_kev(session: requests.Session, force: bool = False) -> dict[str, Any]:
    """Download official CISA KEV CSV and JSON catalogs."""
    csv_path = RAW_DIR / "cisa_kev.csv"
    json_path = RAW_DIR / "cisa_kev.json"
    if not force and csv_path.exists() and json_path.exists():
        data = json.loads(json_path.read_text(encoding="utf-8"))
        return {"count": data.get("count", len(data.get("vulnerabilities", []))), "cached": True}

    print("[CISA KEV] Downloading CSV and JSON catalogs...", flush=True)
    r_csv = session.get(CISA_KEV_CSV_URL, timeout=30)
    r_csv.raise_for_status()
    csv_path.write_bytes(r_csv.content)

    r_json = session.get(CISA_KEV_JSON_URL, timeout=30)
    r_json.raise_for_status()
    json_path.write_bytes(r_json.content)

    data = r_json.json()
    return {
        "count": data.get("count", len(data.get("vulnerabilities", []))),
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "cached": False,
    }


def fetch_msrc_updates(session: requests.Session, force: bool = False) -> dict[str, Any]:
    """Download MSRC CVRF monthly security update documents (2025-Dec to 2026-Dec)."""
    updates_path = RAW_DIR / "msrc_updates.json"
    if force or not updates_path.exists():
        print("[MSRC] Fetching updates index...", flush=True)
        r = session.get(MSRC_UPDATES_URL, timeout=30)
        r.raise_for_status()
        updates_path.write_bytes(r.content)

    updates_index = json.loads(updates_path.read_text(encoding="utf-8"))
    available_ids = {item["ID"] for item in updates_index.get("value", [])}
    fetched_months: list[str] = []

    for month_id in MSRC_MONTHS:
        if month_id not in available_ids:
            continue
        out_path = MSRC_DIR / f"{month_id}.json"
        if not force and out_path.exists():
            fetched_months.append(month_id)
            continue
        print(f"[MSRC] Fetching CVRF document {month_id}...", flush=True)
        resp = session.get(
            f"{MSRC_CVRF_BASE_URL}/{month_id}",
            headers={"Accept": "application/json"},
            timeout=60,
        )
        resp.raise_for_status()
        out_path.write_bytes(resp.content)
        fetched_months.append(month_id)

    return {"months_fetched": fetched_months}


def _clean_html_text(fragment: str) -> str:
    """Strip HTML tags and normalize whitespace."""
    text = re.sub(r"<[^>]+>", " ", fragment)
    return " ".join(text.split())


def _parse_apple_date(text: str) -> str | None:
    """Extract DD Mon YYYY date string from an Apple table row."""
    match = re.search(r"(\d{1,2}\s+[A-Za-z]{3}\s+\d{4})", text)
    if not match:
        return None
    try:
        dt = datetime.strptime(match.group(1), "%d %b %Y")
        return dt.strftime("%Y-%m-%d")
    except ValueError:
        return None


def _parse_apple_advisory_cves(html: str) -> list[dict[str, Any]]:
    """Extract CVE-IDs and component headings from an Apple security advisory HTML page."""
    # Apple structures each entry around a heading (<h2/h3>) followed by Impact / Description / CVE-YYYY-NNNN
    entries: list[dict[str, Any]] = []
    # Split by h2/h3 headings while keeping the heading text
    sections = re.split(r"(<h[23][^>]*>.*?</h[23]>)", html, flags=re.S | re.I)
    current_component = "General"
    for chunk in sections:
        if re.match(r"^<h[23]\b", chunk, re.I):
            heading = _clean_html_text(chunk)
            if heading and heading.lower() not in {"about apple security updates"}:
                current_component = heading
            continue
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", chunk)))
        if not cves:
            continue
        plain = _clean_html_text(chunk)
        for cve_id in cves:
            entries.append(
                {
                    "cve_id": cve_id,
                    "component": current_component,
                    "snippet": plain[:350],
                }
            )
    return entries


def fetch_apple_advisories(session: requests.Session, force: bool = False) -> dict[str, Any]:
    """Download Apple Security Releases index and macOS advisories in the observation window."""
    index_path = RAW_DIR / "apple_100100.html"
    parsed_path = RAW_DIR / "apple_advisories.json"
    browser_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}

    if force or not index_path.exists():
        print("[Apple] Fetching Security Releases index (100100)...", flush=True)
        resp = session.get(APPLE_RELEASES_URL, headers=browser_headers, timeout=30)
        resp.raise_for_status()
        index_path.write_text(resp.text, encoding="utf-8")

    index_html = index_path.read_text(encoding="utf-8")
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", index_html, flags=re.S | re.I)
    advisories: list[dict[str, Any]] = []

    for row in rows:
        row_text = _clean_html_text(row)
        rel_date = _parse_apple_date(row_text)
        if not rel_date or not ("2025-12-01" <= rel_date <= "2026-12-06"):
            continue
        lower = row_text.lower()
        is_macos_os = (
            "macos golden gate 27" in lower
            or "macos tahoe 26" in lower
            or "background security improvements" in lower
        )
        is_standalone_app = any(
            lower.startswith(prefix)
            for prefix in ("safari ", "xcode ", "keynote ", "pages ", "numbers ", "swift ", "garageband")
        )
        links = re.findall(r'href=["\'](https://support\.apple\.com/[^"\']+)["\']', row, flags=re.I)
        if not (is_macos_os or is_standalone_app) or not links:
            continue

        url = links[0]
        doc_id = url.rstrip("/").split("/")[-1]
        adv_html_path = APPLE_DIR / f"{doc_id}.html"
        if force or not adv_html_path.exists():
            print(f"[Apple] Fetching advisory {doc_id} ({rel_date})...", flush=True)
            r_adv = session.get(url, headers=browser_headers, timeout=30)
            r_adv.raise_for_status()
            adv_html_path.write_text(r_adv.text, encoding="utf-8")
        adv_html = adv_html_path.read_text(encoding="utf-8")
        cve_entries = _parse_apple_advisory_cves(adv_html)

        line_tag = "other"
        if "golden gate 27" in lower:
            line_tag = "macos_27_golden_gate"
        elif "tahoe 26" in lower:
            line_tag = "macos_26_tahoe"
        elif "background security improvements" in lower:
            line_tag = "background_security_improvement"
        elif is_standalone_app:
            line_tag = "apple_standalone_app"

        advisories.append(
            {
                "doc_id": doc_id,
                "url": url,
                "release_date": rel_date,
                "category": line_tag,
                "is_core_os_advisory": is_macos_os and not is_standalone_app,
                "summary_row": row_text,
                "cve_count": len({e["cve_id"] for e in cve_entries}),
                "entries": cve_entries,
            }
        )

    save_json(parsed_path, advisories)
    return {"advisories_fetched": len(advisories)}


def fetch_ubuntu_data(session: requests.Session, force: bool = False) -> dict[str, Any]:
    """Download Ubuntu 26.04 LTS (resolute) notices and official component source indexes."""
    notices_path = RAW_DIR / "ubuntu_resolute_notices.json"
    pkg_map_path = RAW_DIR / "ubuntu_resolute_packages.json"

    if force or not notices_path.exists():
        print("[Ubuntu] Fetching resolute security notices...", flush=True)
        notices: list[dict[str, Any]] = []
        offset = 0
        total = None
        while True:
            resp = session.get(
                UBUNTU_NOTICES_URL,
                params={"release": "resolute", "limit": 20, "offset": offset},
                timeout=30,
            )
            resp.raise_for_status()
            payload = resp.json()
            batch = payload.get("notices", [])
            if total is None:
                total = payload.get("total_results", 0)
            if not batch:
                break
            notices.extend(batch)
            offset += len(batch)
            if offset % 100 == 0 or offset >= total:
                print(f"  [Ubuntu] notices fetched {offset}/{total}", flush=True)
            if offset >= total:
                break
        save_json(notices_path, {"release": "resolute", "total_results": len(notices), "notices": notices})
    else:
        notices = json.loads(notices_path.read_text(encoding="utf-8")).get("notices", [])

    if force or not pkg_map_path.exists():
        print("[Ubuntu] Fetching resolute Sources.xz package component lists...", flush=True)
        component_packages: dict[str, list[str]] = {}
        for comp_name, url in UBUNTU_SOURCES_URLS.items():
            resp = session.get(url, timeout=45)
            resp.raise_for_status()
            text = lzma.decompress(resp.content).decode("utf-8", errors="replace")
            pkgs = sorted(set(re.findall(r"^Package:\s*(\S+)", text, flags=re.M)))
            component_packages[comp_name] = pkgs
            print(f"  [Ubuntu] {comp_name}: {len(pkgs)} source packages", flush=True)
        save_json(pkg_map_path, component_packages)
    else:
        component_packages = json.loads(pkg_map_path.read_text(encoding="utf-8"))

    return {
        "notices_count": len(notices),
        "main_packages_count": len(component_packages.get("main", [])),
    }


class NvdRateLimiter:
    """Enforce polite pacing for NVD API v2.0 calls."""

    def __init__(self, min_interval_sec: float = 6.4) -> None:
        self.min_interval = min_interval_sec
        self._last_call = 0.0

    def wait(self) -> None:
        elapsed = time.monotonic() - self._last_call
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_call = time.monotonic()


def _fetch_nvd_query_pages(
    session: requests.Session,
    limiter: NvdRateLimiter,
    base_params: dict[str, Any],
    api_key: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch all paginated CVE records for a single NVD API v2.0 query."""
    headers = {"apiKey": api_key} if api_key else {}
    start_index = 0
    all_vulns: list[dict[str, Any]] = []
    while True:
        limiter.wait()
        params = {**base_params, "resultsPerPage": 2000, "startIndex": start_index}
        resp = session.get(NVD_CVE_API_URL, params=params, headers=headers, timeout=45)
        if resp.status_code in (403, 429):
            print(f"  [NVD] Rate limit status {resp.status_code}; backing off 30s...", flush=True)
            time.sleep(30)
            continue
        resp.raise_for_status()
        data = resp.json()
        batch = data.get("vulnerabilities", [])
        all_vulns.extend(batch)
        total = data.get("totalResults", 0)
        if start_index + len(batch) >= total or not batch:
            break
        start_index += len(batch)
    return all_vulns


def fetch_nvd_datasets(
    session: requests.Session,
    api_key: str | None = None,
    force: bool = False,
) -> dict[str, int]:
    """Fetch NVD API v2.0 records across uniform 2025-12-01..2026-12-06 windows."""
    limiter = NvdRateLimiter(min_interval_sec=0.8 if api_key else 6.4)
    query_specs = [
        ("nvd_microsoft_cna", {"sourceIdentifier": "secure@microsoft.com"}),
        ("nvd_apple_cna", {"sourceIdentifier": "product-security@apple.com"}),
        ("nvd_apple_macos_cpe", {"virtualMatchString": "cpe:2.3:o:apple:macos"}),
        ("nvd_ubuntu_cna", {"sourceIdentifier": "security@ubuntu.com"}),
        ("nvd_linux_kernel_cna", {"sourceIdentifier": "416baaa9-dc9f-4396-8d5f-8c081fb06d67"}),
        ("nvd_ubuntu_cpe", {"virtualMatchString": "cpe:2.3:o:canonical:ubuntu_linux"}),
    ]

    counts: dict[str, int] = {}
    for name, filter_params in query_specs:
        out_path = NVD_DIR / f"{name}.json"
        if not force and out_path.exists():
            cached = json.loads(out_path.read_text(encoding="utf-8"))
            counts[name] = len(cached.get("vulnerabilities", []))
            continue

        print(f"[NVD] Fetching {name} across {len(OBSERVATION_WINDOWS)} windows...", flush=True)
        merged: dict[str, dict[str, Any]] = {}
        for idx, (start_dt, end_dt) in enumerate(OBSERVATION_WINDOWS, start=1):
            params = {**filter_params, "pubStartDate": start_dt, "pubEndDate": end_dt}
            vulns = _fetch_nvd_query_pages(session, limiter, params, api_key=api_key)
            for item in vulns:
                cve_id = item["cve"]["id"]
                merged[cve_id] = item
            print(f"  [NVD] {name} window {idx}/4 ({start_dt[:10]}..{end_dt[:10]}): {len(vulns)} records", flush=True)

        save_json(
            out_path,
            {
                "query_name": name,
                "filter_params": filter_params,
                "windows": OBSERVATION_WINDOWS,
                "total_unique": len(merged),
                "vulnerabilities": list(merged.values()),
            },
        )
        counts[name] = len(merged)

    return counts


def enrich_missing_nvd_cves(
    session: requests.Session,
    api_key: str | None = None,
    max_lookup: int = 300,
) -> dict[str, int]:
    """Fetch NVD records by cveId for Apple/Ubuntu core-OS CVEs missing from NVD bulk queries."""
    cache_path = NVD_DIR / "nvd_cve_enrichment.json"
    cache: dict[str, Any] = {}
    if cache_path.exists():
        cache = json.loads(cache_path.read_text(encoding="utf-8"))

    # Index already-fetched NVD CVEs
    known_nvd: set[str] = set(cache.keys())
    for p in NVD_DIR.glob("nvd_*.json"):
        if p.name == "nvd_cve_enrichment.json":
            continue
        data = json.loads(p.read_text(encoding="utf-8"))
        for v in data.get("vulnerabilities", []):
            known_nvd.add(v["cve"]["id"])

    candidate_cves: set[str] = set()
    # 1) Apple core macOS advisories (only 2025/2026 CVEs to keep relevant to observation window)
    apple_path = RAW_DIR / "apple_advisories.json"
    if apple_path.exists():
        for adv in json.loads(apple_path.read_text(encoding="utf-8")):
            if adv.get("is_core_os_advisory"):
                for entry in adv.get("entries", []):
                    cid = entry["cve_id"]
                    if cid.startswith(("CVE-2025-", "CVE-2026-")):
                        candidate_cves.add(cid)

    # 2) Ubuntu resolute core OS/kernel notices (main/restricted source packages)
    notices_path = RAW_DIR / "ubuntu_resolute_notices.json"
    pkgs_path = RAW_DIR / "ubuntu_resolute_packages.json"
    if notices_path.exists() and pkgs_path.exists():
        pkg_data = json.loads(pkgs_path.read_text(encoding="utf-8"))
        core_pkgs = set(pkg_data.get("main", [])) | set(pkg_data.get("restricted", []))
        core_pkgs |= set(pkg_data.get("main_security", [])) | set(pkg_data.get("main_updates", []))
        for notice in json.loads(notices_path.read_text(encoding="utf-8")).get("notices", []):
            pub = notice.get("published", "")[:10]
            if not ("2025-12-01" <= pub <= "2026-12-06"):
                continue
            src_pkgs = {
                p.get("name")
                for p in notice.get("release_packages", {}).get("resolute", [])
                if p.get("is_source")
            }
            if src_pkgs & core_pkgs:
                for cid in notice.get("cves_ids", []):
                    if cid.startswith(("CVE-2025-", "CVE-2026-")):
                        candidate_cves.add(cid)

    missing = sorted(candidate_cves - known_nvd)
    print(f"[NVD Enrich] Candidate core Apple/Ubuntu 2025-2026 CVEs: {len(candidate_cves)}, missing in bulk NVD: {len(missing)}", flush=True)

    limiter = NvdRateLimiter(min_interval_sec=0.8 if api_key else 6.4)
    headers = {"apiKey": api_key} if api_key else {}
    fetched_now = 0
    for idx, cid in enumerate(missing[:max_lookup], start=1):
        limiter.wait()
        resp = session.get(NVD_CVE_API_URL, params={"cveId": cid}, headers=headers, timeout=30)
        if resp.status_code in (403, 429):
            print(f"  [NVD Enrich] Rate limit {resp.status_code}; sleeping 30s...", flush=True)
            time.sleep(30)
            resp = session.get(NVD_CVE_API_URL, params={"cveId": cid}, headers=headers, timeout=30)
        if resp.ok:
            vulns = resp.json().get("vulnerabilities", [])
            cache[cid] = vulns[0] if vulns else None
            fetched_now += 1
        if idx % 20 == 0 or idx == min(len(missing), max_lookup):
            save_json(cache_path, cache)
            print(f"  [NVD Enrich] Progress {idx}/{min(len(missing), max_lookup)}", flush=True)

    save_json(cache_path, cache)
    return {
        "candidate_core_cves": len(candidate_cves),
        "missing_before_enrich": len(missing),
        "enriched_now": fetched_now,
        "remaining_missing": max(0, len(missing) - fetched_now),
    }


def _collect_target_cve_ids() -> set[str]:
    """Gather all CVE IDs referenced across MSRC, Apple advisories, Ubuntu notices, and CISA KEV."""
    targets: set[str] = set()
    kev_path = RAW_DIR / "cisa_kev.json"
    if kev_path.exists():
        for item in json.loads(kev_path.read_text(encoding="utf-8")).get("vulnerabilities", []):
            targets.add(item["cveID"])
    for mf in MSRC_DIR.glob("*.json"):
        for v in json.loads(mf.read_text(encoding="utf-8")).get("Vulnerability", []):
            cid = v.get("CVE", "")
            if cid.startswith("CVE-"):
                targets.add(cid)
    apple_path = RAW_DIR / "apple_advisories.json"
    if apple_path.exists():
        for adv in json.loads(apple_path.read_text(encoding="utf-8")):
            for entry in adv.get("entries", []):
                targets.add(entry["cve_id"])
    notices_path = RAW_DIR / "ubuntu_resolute_notices.json"
    if notices_path.exists():
        for notice in json.loads(notices_path.read_text(encoding="utf-8")).get("notices", []):
            targets.update(notice.get("cves_ids", []))
    return targets


def fetch_nvd_full_period(
    session: requests.Session,
    api_key: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Fetch complete NVD API v2.0 pages across 2025-12-01..2026-12-06 (compressed raw + matched index)."""
    matched_path = NVD_DIR / "nvd_period_matched.json"
    if not force and matched_path.exists():
        cached = json.loads(matched_path.read_text(encoding="utf-8"))
        return {
            "total_nvd_scanned": cached.get("total_nvd_scanned", 0),
            "matched_records": cached.get("matched_records", 0),
            "cached": True,
        }

    target_cves = _collect_target_cve_ids()
    limiter = NvdRateLimiter(min_interval_sec=0.8 if api_key else 6.3)
    headers = {"apiKey": api_key} if api_key else {}
    matched: dict[str, dict[str, Any]] = {}
    total_scanned = 0

    for w_idx, (start_dt, end_dt) in enumerate(OBSERVATION_WINDOWS, start=1):
        start_index = 0
        page_num = 0
        while True:
            page_num += 1
            page_gz = NVD_PAGES_DIR / f"w{w_idx}_p{page_num:02d}.json.gz"
            if not force and page_gz.exists():
                data = json.loads(gzip.decompress(page_gz.read_bytes()).decode("utf-8"))
            else:
                params = {
                    "pubStartDate": start_dt,
                    "pubEndDate": end_dt,
                    "resultsPerPage": 2000,
                    "startIndex": start_index,
                }
                raw_bytes = None
                for attempt in range(1, 5):
                    limiter.wait()
                    try:
                        resp = session.get(NVD_CVE_API_URL, params=params, headers=headers, timeout=120)
                        if resp.status_code in (403, 429):
                            print(f"  [NVD Full] Rate limit {resp.status_code}; sleeping 30s...", flush=True)
                            time.sleep(30)
                            continue
                        resp.raise_for_status()
                        raw_bytes = resp.content
                        break
                    except (requests.exceptions.RequestException, TimeoutError) as exc:
                        wait_sec = 10 * attempt
                        print(
                            f"  [NVD Full] Transient error on W{w_idx} P{page_num} "
                            f"(attempt {attempt}/4): {exc}; retrying in {wait_sec}s...",
                            flush=True,
                        )
                        time.sleep(wait_sec)
                if raw_bytes is None:
                    raise RuntimeError(f"Failed to fetch NVD page W{w_idx} P{page_num} after 4 attempts.")
                page_gz.write_bytes(gzip.compress(raw_bytes))
                data = json.loads(raw_bytes.decode("utf-8"))

            vulns = data.get("vulnerabilities", [])
            total = data.get("totalResults", 0)
            total_scanned += len(vulns)
            for item in vulns:
                cid = item["cve"]["id"]
                if cid in target_cves:
                    matched[cid] = item

            print(
                f"  [NVD Full] Window {w_idx}/4 page {page_num}: "
                f"{start_index + len(vulns)}/{total} (matched so far: {len(matched)})",
                flush=True,
            )
            if start_index + len(vulns) >= total or not vulns:
                break
            start_index += len(vulns)

    save_json(
        matched_path,
        {
            "observation_period": {"start": "2025-12-01", "end": "2026-12-06"},
            "total_nvd_scanned": total_scanned,
            "matched_records": len(matched),
            "vulnerabilities": list(matched.values()),
        },
    )
    return {"total_nvd_scanned": total_scanned, "matched_records": len(matched), "cached": False}


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch raw vulnerability data for OS security study.")
    parser.add_argument("--api-key", default=None, help="Optional NVD API key for faster rate limits.")
    parser.add_argument("--force", action="store_true", help="Re-download existing raw files.")
    parser.add_argument("--max-enrich", type=int, default=0, help="Max missing CVE IDs to look up via NVD.")
    parser.add_argument("--skip-full-nvd", action="store_true", help="Skip downloading full 12-month NVD pages.")
    args = parser.parse_args()

    ensure_dirs()
    session = build_session()
    manifest: dict[str, Any] = {
        "fetched_at_utc": datetime.now(timezone.utc).isoformat(),
        "observation_period": {"start": "2025-12-01", "end": "2026-12-06"},
    }

    manifest["cisa_kev"] = fetch_cisa_kev(session, force=args.force)
    manifest["msrc"] = fetch_msrc_updates(session, force=args.force)
    manifest["apple"] = fetch_apple_advisories(session, force=args.force)
    manifest["ubuntu"] = fetch_ubuntu_data(session, force=args.force)
    manifest["nvd_bulk"] = fetch_nvd_datasets(session, api_key=args.api_key, force=args.force)
    if not args.skip_full_nvd:
        manifest["nvd_full_period"] = fetch_nvd_full_period(session, api_key=args.api_key, force=args.force)
    if args.max_enrich > 0:
        manifest["nvd_enrich"] = enrich_missing_nvd_cves(session, api_key=args.api_key, max_lookup=args.max_enrich)

    save_json(RAW_DIR / "fetch_manifest.json", manifest)
    print("\n=== FETCH COMPLETE ===", flush=True)
    print(json.dumps(manifest, indent=2), flush=True)


if __name__ == "__main__":
    main()

