"""Vulnerability data cleaning, filtering, and quantitative analysis pipeline.

Reads unmodified raw data from ``data/raw/``, applies explicit apple-to-apple
filtering to separate core OS/kernel components from third-party applications,
computes CVSS, CWE, and CISA KEV metrics, and outputs cleaned datasets plus
``data/processed/summary_stats.json`` and ``data/processed/summary_tables.csv``.
"""

from __future__ import annotations

import csv
import json
import re
import statistics
from collections import Counter
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT_DIR / "data" / "raw"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

PERIOD_START = "2025-12-01"
PERIOD_END = "2026-12-06"

# Explicit non-core server, database, runtime, and desktop/user apps in Ubuntu main
UBUNTU_NON_CORE_MAIN = {
    "mysql-8.4", "postgresql-18", "mariadb", "valkey", "memcached",
    "rabbitmq-server", "librabbitmq", "ceph",
    "apache2", "nginx", "haproxy", "squid", "exim4", "dovecot", "postfix",
    "bind9", "unbound", "frr", "net-snmp", "awstats", "fetchmail", "samba",
    "strongswan", "openvpn", "freeipmi",
    "openjdk-25", "ca-certificates-java", "dotnet10", "php8.5", "python3.14",
    "erlang", "perl", "ruby3.3", "ruby-rack", "ruby-rack-session", "puma",
    "pyjwt", "pymongo", "python-tornado", "pyasn1", "python-django",
    "python-urllib3", "python-oauthlib", "python-cryptography", "python-webob",
    "twisted", "lxml", "sqlparse", "requests", "python-idna",
    "python-httplib2", "mako", "pillow", "protobuf",
    "libdbi-perl", "libcpanel-json-xs-perl", "libnet-cidr-lite-perl",
    "libxs-parse-keyword-perl", "libauthen-sasl-perl", "libhttp-date-perl",
    "libhtml-parser-perl", "libhttp-daemon-perl", "libwww-perl",
    "libtemplate-perl", "libgd-perl",
    "keystone", "aodh", "designate", "swift", "containerd-app",
    "containerd-stable", "libvirt", "libvirt-hwe", "google-guest-agent",
    "wsl-pro-service", "adsys", "cloud-init",
    "freerdp3", "libreoffice", "clamav", "vim", "mutt", "transmission",
    "papers", "yelp", "tmux", "nano", "git", "editorconfig-core", "jq",
    "hplip", "spice-vdagent", "webkit2gtk", "libvncserver",
}

CWE_NAMES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-59": "Improper Link Resolution Before File Access",
    "CWE-119": "Improper Restriction of Operations within Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input",
    "CWE-121": "Stack-based Buffer Overflow",
    "CWE-122": "Heap-based Buffer Overflow",
    "CWE-125": "Out-of-bounds Read",
    "CWE-126": "Buffer Over-read",
    "CWE-176": "Improper Handling of Unicode Encoding",
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-248": "Uncaught Exception",
    "CWE-252": "Unchecked Return Value",
    "CWE-281": "Improper Preservation of Permissions",
    "CWE-284": "Improper Access Control",
    "CWE-362": "Race Condition",
    "CWE-367": "TOCTOU Race Condition",
    "CWE-401": "Missing Release of Memory after Effective Lifetime",
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-426": "Untrusted Search Path",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-497": "Exposure of Sensitive System Information",
    "CWE-667": "Improper Locking",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-787": "Out-of-bounds Write",
    "CWE-822": "Untrusted Pointer Dereference",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-908": "Use of Uninitialized Resource",
}

MEMORY_SAFETY_CWES = {
    "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-126",
    "CWE-190", "CWE-401", "CWE-415", "CWE-416", "CWE-476", "CWE-787",
    "CWE-822", "CWE-908",
}
ACCESS_CONTROL_CWES = {"CWE-22", "CWE-59", "CWE-269", "CWE-281", "CWE-284", "CWE-426", "CWE-693", "CWE-732", "CWE-862", "CWE-863"}
CONCURRENCY_CWES = {"CWE-362", "CWE-367", "CWE-667"}


def load_json(path: Path) -> Any:
    """Load UTF-8 JSON file."""
    return json.loads(path.read_text(encoding="utf-8"))


def build_cwe_name_map() -> dict[str, str]:
    """Augment baseline CWE name dictionary from MSRC CVRF CWE descriptions."""
    mapping = dict(CWE_NAMES)
    for mf in (RAW_DIR / "msrc").glob("*.json"):
        for vuln in load_json(mf).get("Vulnerability", []):
            for cwe in vuln.get("CWE", []):
                cid, val = cwe.get("ID"), cwe.get("Value")
                if cid and val and cid not in mapping:
                    mapping[cid] = val
    return mapping


def extract_nvd_cvss(cve: dict[str, Any]) -> tuple[float | None, str | None, str]:
    """Extract primary NVD Base Score (preferring CVSS v3.1/v3.0, falling back to v4.0)."""
    metrics = cve.get("metrics", {})
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0")):
        items = metrics.get(key)
        if not items:
            continue
        chosen = [x for x in items if x.get("type") == "Primary"] or items
        data = chosen[0]["cvssData"]
        score = float(data["baseScore"])
        return score, version, severity_bucket(score)
    return None, None, "Unscored"


def severity_bucket(score: float | None) -> str:
    """Classify CVSS score into standard NVD qualitative severity buckets."""
    if score is None:
        return "Unscored"
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def extract_nvd_cwes(cve: dict[str, Any]) -> list[str]:
    """Extract unique valid CWE-NNN identifiers from NVD weaknesses."""
    found: list[str] = []
    for weak in cve.get("weaknesses", []):
        for desc in weak.get("description", []):
            val = desc.get("value", "")
            if re.match(r"^CWE-\d+$", val) and val not in found:
                found.append(val)
    return found


def build_windows_cohorts(nvd_map: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, int]]:
    """Extract deduplicated Windows 11 core OS and 26H2 CVE cohorts from MSRC + NVD."""
    all_msrc_cves: set[str] = set()
    win11_ext_only: set[str] = set()
    win11_core_raw: dict[str, dict[str, Any]] = {}
    win11_26h2_raw: dict[str, dict[str, Any]] = {}

    for mf in sorted((RAW_DIR / "msrc").glob("*.json")):
        doc = load_json(mf)
        pt = doc.get("ProductTree", {}).get("FullProductName", [])
        os_pids = {p["ProductID"] for p in pt if re.match(r"^Windows 11 (Version|for )", p.get("Value", ""), re.I)}
        os_26h2_pids = {p["ProductID"] for p in pt if re.match(r"^Windows 11 Version 26H2 for ", p.get("Value", ""), re.I)}
        ext_pids = {p["ProductID"] for p in pt if "Windows 11" in p.get("Value", "") and p["ProductID"] not in os_pids}

        for vuln in doc.get("Vulnerability", []):
            cid = vuln.get("CVE", "")
            if not cid.startswith("CVE-"):
                continue
            all_msrc_cves.add(cid)
            vp = {pid for ps in vuln.get("ProductStatuses", []) for pid in ps.get("ProductID", [])}
            title = vuln.get("Title", {}).get("Value", "")
            if vp & os_pids:
                win11_core_raw[cid] = {"title": title, "is_26h2": cid in win11_26h2_raw or bool(vp & os_26h2_pids)}
                if vp & os_26h2_pids:
                    win11_26h2_raw[cid] = {"title": title}
            elif vp & ext_pids:
                win11_ext_only.add(cid)

    win11_ext_only -= set(win11_core_raw)
    win11_core = {cid: meta for cid, meta in win11_core_raw.items() if cid in nvd_map}
    win11_26h2 = {cid: meta for cid, meta in win11_26h2_raw.items() if cid in nvd_map}

    audit = {
        "raw_all_msrc_cves": len(all_msrc_cves),
        "excluded_non_win11_products": len(all_msrc_cves - set(win11_core_raw) - win11_ext_only),
        "excluded_store_extensions_and_dotnet_only": len(win11_ext_only),
        "excluded_outside_nvd_period": len(win11_core_raw) - len(win11_core),
        "final_core_in_period": len(win11_core),
        "final_26h2_in_period": len(win11_26h2),
    }
    return {"core": win11_core, "sub_26h2": win11_26h2}, audit


def build_macos_cohorts(nvd_map: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, int]]:
    """Extract deduplicated macOS core OS and macOS 27 Golden Gate cohorts."""
    advs = load_json(RAW_DIR / "apple_advisories.json")
    nvd_macos_cpe = load_json(RAW_DIR / "nvd" / "nvd_apple_macos_cpe.json")["vulnerabilities"]

    core_raw: dict[str, dict[str, Any]] = {}
    gg27_raw: dict[str, dict[str, Any]] = {}
    standalone_app_cves: set[str] = set()

    for adv in advs:
        cat = adv.get("category")
        for entry in adv.get("entries", []):
            cid = entry["cve_id"]
            if adv.get("is_core_os_advisory"):
                rec = core_raw.setdefault(cid, {"components": set(), "is_macos_27": False})
                rec["components"].add(entry["component"])
                if cat == "macos_27_golden_gate":
                    rec["is_macos_27"] = True
                    gg27_raw.setdefault(cid, {"components": set()})["components"].add(entry["component"])
            else:
                standalone_app_cves.add(cid)

    standalone_app_cves -= set(core_raw)
    nvd_cpe_ids = {v["cve"]["id"] for v in nvd_macos_cpe}
    third_party_cpe_excluded = len(nvd_cpe_ids - set(core_raw))

    core_in_period = {
        cid: {"components": sorted(meta["components"]), "is_macos_27": meta["is_macos_27"]}
        for cid, meta in core_raw.items()
        if cid in nvd_map
    }
    gg27_in_period = {
        cid: {"components": sorted(meta["components"])}
        for cid, meta in gg27_raw.items()
        if cid in nvd_map
    }

    audit = {
        "raw_nvd_macos_cpe_records": len(nvd_cpe_ids),
        "raw_apple_core_advisory_cves": len(core_raw),
        "excluded_third_party_nvd_cpe_apps": third_party_cpe_excluded,
        "excluded_standalone_apple_apps_only": len(standalone_app_cves),
        "excluded_outside_nvd_period": len(core_raw) - len(core_in_period),
        "final_core_in_period": len(core_in_period),
        "final_macos_27_in_period": len(gg27_in_period),
    }
    return {"core": core_in_period, "sub_27": gg27_in_period}, audit


def build_ubuntu_cohorts(nvd_map: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Extract deduplicated Ubuntu 26.04 LTS (resolute) core OS + kernel cohorts."""
    notices = load_json(RAW_DIR / "ubuntu_resolute_notices.json")["notices"]
    pkgs = load_json(RAW_DIR / "ubuntu_resolute_packages.json")
    main_pkgs = set(pkgs["main"]) | set(pkgs["restricted"]) | set(pkgs["main_security"]) | set(pkgs["main_updates"])

    all_raw: set[str] = set()
    universe_only: set[str] = set()
    non_core_main_only: set[str] = set()
    kernel_raw: dict[str, set[str]] = {}
    userland_raw: dict[str, set[str]] = {}
    rust_comparison: dict[str, list[str]] = {"rust-coreutils": [], "coreutils": [], "sudo": [], "rust-sudo-rs": []}

    for notice in notices:
        pub = notice.get("published", "")[:10]
        if not (PERIOD_START <= pub <= PERIOD_END):
            continue
        cids = set(notice.get("cves_ids", []))
        all_raw |= cids
        src = {p["name"] for p in notice.get("release_packages", {}).get("resolute", []) if p.get("is_source")}

        for track_pkg in rust_comparison:
            if track_pkg in src:
                rust_comparison[track_pkg].extend(sorted(cids))

        main_src = src & main_pkgs
        if not main_src:
            universe_only |= cids
            continue

        core_hit = False
        for s in main_src:
            if s.startswith("linux"):
                core_hit = True
                for cid in cids:
                    kernel_raw.setdefault(cid, set()).add(s)
            elif s not in UBUNTU_NON_CORE_MAIN:
                core_hit = True
                for cid in cids:
                    userland_raw.setdefault(cid, set()).add(s)
        if not core_hit:
            non_core_main_only |= cids

    core_all_raw = set(kernel_raw) | set(userland_raw)
    universe_only -= core_all_raw
    non_core_main_only -= core_all_raw

    kernel_in_period = {cid: {"packages": sorted(kernel_raw[cid])} for cid in kernel_raw if cid in nvd_map}
    userland_in_period = {cid: {"packages": sorted(userland_raw[cid])} for cid in userland_raw if cid in nvd_map}
    core_in_period: dict[str, dict[str, Any]] = {}
    for cid in set(kernel_in_period) | set(userland_in_period):
        pkgs_list = sorted(kernel_raw.get(cid, set()) | userland_raw.get(cid, set()))
        core_in_period[cid] = {
            "packages": pkgs_list,
            "is_kernel": cid in kernel_in_period,
            "is_userland": cid in userland_in_period,
        }

    audit = {
        "raw_all_resolute_usn_cves": len(all_raw),
        "excluded_universe_only": len(universe_only),
        "excluded_non_core_main_apps": len(non_core_main_only),
        "excluded_outside_nvd_period": len(core_all_raw) - len(core_in_period),
        "final_core_in_period": len(core_in_period),
        "final_kernel_in_period": len(kernel_in_period),
        "final_userland_in_period": len(userland_in_period),
        "rust_vs_c_notice_cves": {k: sorted(set(v)) for k, v in rust_comparison.items()},
    }
    return {"core": core_in_period, "kernel": kernel_in_period, "userland": userland_in_period}, audit


def summarize_cohort(
    cohort_id: str,
    label: str,
    cve_ids: set[str],
    nvd_map: dict[str, dict[str, Any]],
    kev_map: dict[str, dict[str, Any]],
    cwe_names: dict[str, str],
) -> dict[str, Any]:
    """Compute standardized CVSS, CWE, monthly trend, and CISA KEV metrics."""
    scores: list[float] = []
    cvss_versions: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    cwe_counts: Counter[str] = Counter()
    cwe_family_counts: Counter[str] = Counter()
    monthly_counts: Counter[str] = Counter()
    with_real_cwe = 0
    kev_entries: list[dict[str, Any]] = []

    for cid in sorted(cve_ids):
        cve = nvd_map[cid]
        pub_month = cve.get("published", "")[:7]
        if pub_month:
            monthly_counts[pub_month] += 1

        score, ver, sev = extract_nvd_cvss(cve)
        severity_counts[sev] += 1
        if score is not None and ver is not None:
            scores.append(score)
            cvss_versions[ver] += 1

        cwes = extract_nvd_cwes(cve)
        if cwes:
            with_real_cwe += 1
            for cwe in cwes:
                cwe_counts[cwe] += 1
            # Assign family classification once per CVE if any matching CWE present
            cwe_set = set(cwes)
            if cwe_set & MEMORY_SAFETY_CWES:
                cwe_family_counts["Memory Safety & Corruption"] += 1
            if cwe_set & ACCESS_CONTROL_CWES:
                cwe_family_counts["Access Control & Privilege"] += 1
            if cwe_set & CONCURRENCY_CWES:
                cwe_family_counts["Concurrency & Synchronization"] += 1
            if not (cwe_set & (MEMORY_SAFETY_CWES | ACCESS_CONTROL_CWES | CONCURRENCY_CWES)):
                cwe_family_counts["Other Logic / Input / Crypto"] += 1

        if cid in kev_map:
            k = kev_map[cid]
            kev_entries.append(
                {
                    "cve_id": cid,
                    "vendor_project": k.get("vendorProject"),
                    "product": k.get("product"),
                    "vulnerability_name": k.get("vulnerabilityName"),
                    "date_added": k.get("dateAdded"),
                    "published": cve.get("published", "")[:10],
                    "cvss_score": score,
                    "cvss_severity": sev,
                    "cwes": cwes,
                }
            )

    total = len(cve_ids)
    scored = len(scores)
    top_cwes = []
    for cwe_id, cnt in cwe_counts.most_common(10):
        top_cwes.append(
            {
                "cwe_id": cwe_id,
                "name": cwe_names.get(cwe_id, "Unknown"),
                "count": cnt,
                "pct_of_cwe_classified": round(100.0 * cnt / with_real_cwe, 2) if with_real_cwe else 0.0,
                "pct_of_total": round(100.0 * cnt / total, 2) if total else 0.0,
            }
        )

    sev_dist = {}
    for sev_key in ("Low", "Medium", "High", "Critical", "Unscored"):
        cnt = severity_counts.get(sev_key, 0)
        sev_dist[sev_key] = {
            "count": cnt,
            "pct_of_total": round(100.0 * cnt / total, 2) if total else 0.0,
            "pct_of_scored": round(100.0 * cnt / scored, 2) if scored and sev_key != "Unscored" else None,
        }

    return {
        "cohort_id": cohort_id,
        "label": label,
        "total_cves": total,
        "scored_cves": scored,
        "unscored_cves": total - scored,
        "cvss_versions_used": dict(cvss_versions),
        "cvss_mean": round(statistics.mean(scores), 2) if scores else None,
        "cvss_median": round(statistics.median(scores), 2) if scores else None,
        "cvss_stdev": round(statistics.stdev(scores), 2) if len(scores) > 1 else None,
        "cvss_min": min(scores) if scores else None,
        "cvss_max": max(scores) if scores else None,
        "severity_distribution": sev_dist,
        "cwe_classified_cves": with_real_cwe,
        "cwe_unclassified_cves": total - with_real_cwe,
        "top_10_cwes": top_cwes,
        "cwe_family_distribution": {
            fam: {
                "count": cnt,
                "pct_of_cwe_classified": round(100.0 * cnt / with_real_cwe, 2) if with_real_cwe else 0.0,
            }
            for fam, cnt in cwe_family_counts.most_common()
        },
        "cisa_kev_count": len(kev_entries),
        "cisa_kev_pct_of_total": round(100.0 * len(kev_entries) / total, 3) if total else 0.0,
        "cisa_kev_entries": kev_entries,
        "monthly_counts": dict(sorted(monthly_counts.items())),
    }


def export_cleaned_csv(
    cohorts_for_csv: list[tuple[str, dict[str, dict[str, Any]]]],
    nvd_map: dict[str, dict[str, Any]],
    kev_map: dict[str, dict[str, Any]],
) -> None:
    """Write normalized cleaned CVE dataset to ``data/processed/cleaned_cves.csv``."""
    out_path = PROCESSED_DIR / "cleaned_cves.csv"
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "os_family", "cve_id", "published_date", "cvss_score", "cvss_version",
            "cvss_severity", "primary_cwe", "all_cwes", "in_cisa_kev", "metadata_tags",
        ])
        for os_family, mapping in cohorts_for_csv:
            for cid in sorted(mapping):
                cve = nvd_map[cid]
                score, ver, sev = extract_nvd_cvss(cve)
                cwes = extract_nvd_cwes(cve)
                meta = mapping[cid]
                writer.writerow([
                    os_family,
                    cid,
                    cve.get("published", "")[:10],
                    score if score is not None else "",
                    ver or "",
                    sev,
                    cwes[0] if cwes else "NVD-CWE-noinfo",
                    ";".join(cwes),
                    "1" if cid in kev_map else "0",
                    json.dumps(meta, ensure_ascii=False),
                ])


def export_summary_tables_csv(summaries: list[dict[str, Any]]) -> None:
    """Write compact summary metrics table to ``data/processed/summary_tables.csv``."""
    out_path = PROCESSED_DIR / "summary_tables.csv"
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "cohort_id", "label", "total_cves", "scored_cves", "unscored_cves",
            "low_count", "medium_count", "high_count", "critical_count",
            "cvss_mean", "cvss_median", "cwe_classified_cves", "top_1_cwe",
            "top_2_cwe", "top_3_cwe", "cisa_kev_count", "cisa_kev_pct",
        ])
        for s in summaries:
            sev = s["severity_distribution"]
            top = s["top_10_cwes"]
            writer.writerow([
                s["cohort_id"],
                s["label"],
                s["total_cves"],
                s["scored_cves"],
                s["unscored_cves"],
                sev["Low"]["count"],
                sev["Medium"]["count"],
                sev["High"]["count"],
                sev["Critical"]["count"],
                s["cvss_mean"],
                s["cvss_median"],
                s["cwe_classified_cves"],
                f"{top[0]['cwe_id']} ({top[0]['count']})" if len(top) > 0 else "",
                f"{top[1]['cwe_id']} ({top[1]['count']})" if len(top) > 1 else "",
                f"{top[2]['cwe_id']} ({top[2]['count']})" if len(top) > 2 else "",
                s["cisa_kev_count"],
                s["cisa_kev_pct_of_total"],
            ])


def main() -> None:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    manifest = load_json(RAW_DIR / "fetch_manifest.json")
    nvd_matched_list = load_json(RAW_DIR / "nvd" / "nvd_period_matched.json")["vulnerabilities"]
    nvd_map = {item["cve"]["id"]: item["cve"] for item in nvd_matched_list}
    kev_raw = load_json(RAW_DIR / "cisa_kev.json")
    kev_map = {v["cveID"]: v for v in kev_raw["vulnerabilities"]}
    cwe_names = build_cwe_name_map()

    win_cohorts, win_audit = build_windows_cohorts(nvd_map)
    mac_cohorts, mac_audit = build_macos_cohorts(nvd_map)
    ubu_cohorts, ubu_audit = build_ubuntu_cohorts(nvd_map)

    cohort_specs = [
        ("windows_11_core", "Windows 11 Pro Core OS (24H2/25H2/26H2)", set(win_cohorts["core"])),
        ("windows_11_26h2", "Windows 11 Pro 26H2 (Oct-Nov 2026)", set(win_cohorts["sub_26h2"])),
        ("macos_core", "macOS Core OS (Tahoe 26 & Golden Gate 27)", set(mac_cohorts["core"])),
        ("macos_27_golden_gate", "macOS 27 Golden Gate (Sep-Nov 2026)", set(mac_cohorts["sub_27"])),
        ("ubuntu_2604_core", "Ubuntu 26.04 LTS Core OS + Kernel 7.0", set(ubu_cohorts["core"])),
        ("ubuntu_2604_kernel", "Ubuntu 26.04 LTS Linux Kernel Only", set(ubu_cohorts["kernel"])),
        ("ubuntu_2604_userland", "Ubuntu 26.04 LTS Core Userland Only", set(ubu_cohorts["userland"])),
    ]

    summaries = [
        summarize_cohort(cid, lbl, cset, nvd_map, kev_map, cwe_names)
        for cid, lbl, cset in cohort_specs
    ]
    summaries_by_id = {s["cohort_id"]: s for s in summaries}

    # Global CISA KEV context (added during observation window)
    kev_window_vendors = Counter(
        v.get("vendorProject")
        for v in kev_raw["vulnerabilities"]
        if PERIOD_START <= v.get("dateAdded", "") <= PERIOD_END
    )

    output = {
        "metadata": {
            "observation_period": {"start": PERIOD_START, "end": PERIOD_END},
            "data_fetched_at_utc": manifest.get("fetched_at_utc"),
            "nvd_total_scanned_in_period": manifest.get("nvd_full_period", {}).get("total_nvd_scanned"),
            "cisa_kev_catalog_version": kev_raw.get("catalogVersion"),
            "cisa_kev_total_entries": len(kev_map),
            "cisa_kev_added_in_period_top_vendors": dict(kev_window_vendors.most_common(10)),
        },
        "filtering_audit": {
            "windows_11": win_audit,
            "macos": mac_audit,
            "ubuntu_2604": ubu_audit,
        },
        "cohorts": summaries_by_id,
    }

    (PROCESSED_DIR / "summary_stats.json").write_text(
        json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    export_summary_tables_csv(summaries)
    export_cleaned_csv(
        [
            ("Windows 11 Core", win_cohorts["core"]),
            ("macOS Core", mac_cohorts["core"]),
            ("Ubuntu 26.04 Core", ubu_cohorts["core"]),
        ],
        nvd_map,
        kev_map,
    )

    print("=== ANALYSIS COMPLETE ===", flush=True)
    for s in summaries:
        print(
            f"{s['cohort_id']:24s} | Total={s['total_cves']:4d} | Scored={s['scored_cves']:4d} "
            f"| Mean={s['cvss_mean']} | Med={s['cvss_median']} | KEV={s['cisa_kev_count']}",
            flush=True,
        )


if __name__ == "__main__":
    main()

