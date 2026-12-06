"""Generate 300 DPI Indonesian-labeled publication figures from processed stats.

Reads exclusively from ``data/processed/summary_stats.json`` and saves four
high-resolution PNG figures under ``figures/`` tailored for two-column A4
scientific printing (SINTA 4 standard).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
STATS_PATH = ROOT_DIR / "data" / "processed" / "summary_stats.json"
FIGURES_DIR = ROOT_DIR / "figures"

# Colorblind-safe Okabe-Ito inspired palette for the 3 operating systems
OS_COLORS = {
    "windows": "#0072B2",  # Deep Blue
    "macos": "#009E73",    # Teal/Emerald
    "ubuntu": "#D55E00",   # Vermilion/Orange
}

CWE_SHORT_ID = {
    "CWE-416": "CWE-416\n(Use After Free)",
    "CWE-122": "CWE-122\n(Heap Overflow)",
    "CWE-125": "CWE-125\n(Out-of-Bounds Read)",
    "CWE-362": "CWE-362\n(Race Condition)",
    "CWE-190": "CWE-190\n(Integer Overflow)",
    "CWE-787": "CWE-787\n(Out-of-Bounds Write)",
    "CWE-119": "CWE-119\n(Memory Buffer Bounds)",
    "CWE-284": "CWE-284\n(Improper Access Ctrl)",
    "CWE-476": "CWE-476\n(NULL Pointer Deref.)",
    "CWE-401": "CWE-401\n(Memory Leak)",
    "CWE-862": "CWE-862\n(Missing Authorization)",
    "CWE-822": "CWE-822\n(Untrusted Pointer)",
}


def fmt_int(val: int) -> str:
    """Format integer with Indonesian dot thousand separator."""
    return f"{val:,}".replace(",", ".")


def fmt_dec(val: float, digits: int = 2) -> str:
    """Format float with Indonesian decimal comma."""
    return f"{val:.{digits}f}".replace(".", ",")


def configure_style() -> None:
    """Set clean white-background publication typography."""
    plt.rcParams.update({
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "axes.edgecolor": "#444444",
        "axes.linewidth": 0.9,
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 11.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 10,
        "xtick.labelsize": 9.5,
        "ytick.labelsize": 9.5,
        "legend.fontsize": 9.5,
        "savefig.dpi": 300,
        "savefig.facecolor": "white",
    })


def generate_fig1_methodology_flow(stats: dict[str, Any]) -> None:
    """Render Figure 1: Mixed-Methods research methodology flowchart."""
    meta = stats["metadata"]
    audit = stats["filtering_audit"]
    cohorts = stats["cohorts"]

    fig, ax = plt.subplots(figsize=(10.5, 6.8), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 10)
    ax.axis("off")

    ax.text(
        5.0, 9.6,
        "Alur Metode Penelitian Komparatif (Mixed-Methods)",
        ha="center", va="center", fontsize=13.5, fontweight="bold", color="#1A1A1A",
    )
    ax.text(
        5.0, 9.22,
        f"Periode Pengamatan Seragam: {meta['observation_period']['start']} s.d. {meta['observation_period']['end']} "
        f"(Total NVD Dipindai: {fmt_int(meta['nvd_total_scanned_in_period'])} CVE)",
        ha="center", va="center", fontsize=9.8, color="#4A4A4A",
    )

    def draw_box(x: float, y: float, w: float, h: float, title: str, body: str, fc: str, ec: str) -> None:
        box = mpatches.FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.08,rounding_size=0.14",
            facecolor=fc, edgecolor=ec, linewidth=1.5,
        )
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 0.28, title, ha="center", va="top", fontsize=10.2, fontweight="bold", color="#111111")
        ax.text(x + w / 2, y + h / 2 - 0.16, body, ha="center", va="center", fontsize=8.9, color="#222222", linespacing=1.32)

    def draw_arrow(x1: float, y1: float, x2: float, y2: float) -> None:
        ax.annotate(
            "", xy=(x2, y2), xytext=(x1, y1),
            arrowprops=dict(arrowstyle="-|>,head_width=0.25,head_length=0.45", lw=1.6, color="#333333"),
        )

    # Row 1: Two parallel acquisition streams
    draw_box(
        0.35, 7.15, 4.45, 1.65,
        "1A. Akuisisi Data Kerentanan Resmi",
        f"• NVD API v2.0 ({fmt_int(meta['nvd_total_scanned_in_period'])} CVE) & CISA KEV ({fmt_int(meta['cisa_kev_total_entries'])} entri)\n"
        f"• Microsoft MSRC CVRF ({fmt_int(audit['windows_11']['raw_all_msrc_cves'])} CVE mentah)\n"
        f"• Apple Security Releases ({fmt_int(audit['macos']['raw_apple_core_advisory_cves'])} CVE inti + 2.658 CPE)\n"
        f"• Ubuntu 26.04 USN ({fmt_int(audit['ubuntu_2604']['raw_all_resolute_usn_cves'])} CVE pada 700 notifikasi)",
        "#EBF4FA", "#0072B2",
    )
    draw_box(
        5.20, 7.15, 4.45, 1.65,
        "1B. Verifikasi Arsitektur Keamanan (5 Dimensi)",
        "• Windows 11 Pro 26H2 (VBS, HVCI, TPM 2.0, BitLocker, UAC)\n"
        "• macOS 27 Golden Gate (Apple Silicon, SIP, KIP, Gatekeeper)\n"
        "• Ubuntu 26.04 LTS (Kernel 7.0, sudo-rs, AppArmor, FDE TPM)\n"
        "• Sumber primer: Microsoft Learn, Apple Security, Canonical",
        "#EAF7F2", "#009E73",
    )

    # Arrows down to stage 2
    draw_arrow(2.58, 7.07, 3.8, 6.50)
    draw_arrow(7.42, 7.07, 6.2, 6.50)

    # Row 2: Cleaning & Filtering
    draw_box(
        0.75, 4.70, 8.50, 1.70,
        "2. Pembersihan, Deduplikasi CVE-ID & Filtering Komponen Inti OS (Apple-to-Apple)",
        "• Eliminasi aplikasi pihak ketiga, ekstensi opsional, & repositori universe non-inti:\n"
        f"  - Windows 11 Core: {fmt_int(cohorts['windows_11_core']['total_cves'])} CVE "
        f"(sub-kohort 26H2: {fmt_int(cohorts['windows_11_26h2']['total_cves'])})\n"
        f"  - macOS Core: {fmt_int(cohorts['macos_core']['total_cves'])} CVE "
        f"(sub-kohort Golden Gate 27: {fmt_int(cohorts['macos_27_golden_gate']['total_cves'])})\n"
        f"  - Ubuntu 26.04 Core: {fmt_int(cohorts['ubuntu_2604_core']['total_cves'])} CVE "
        f"({fmt_int(cohorts['ubuntu_2604_kernel']['total_cves'])} Kernel + {fmt_int(cohorts['ubuntu_2604_userland']['total_cves'])} Userland Inti)",
        "#FFF4E8", "#D55E00",
    )

    draw_arrow(5.0, 4.62, 5.0, 4.08)

    # Row 3: Quantitative & Architectural Analysis
    draw_box(
        0.35, 2.30, 4.45, 1.68,
        "3A. Analisis Profil Kerentanan Kuantitatif",
        "• Distribusi keparahan CVSS (Low–Critical), mean & median\n"
        "• Identifikasi Top 5 CWE & rasio kelemahan memory safety\n"
        "• Irisan eksploitasi nyata CISA KEV vs. skor teoretis CVSS\n"
        "• Evaluasi dampak adopsi komponen Rust (sudo-rs / uutils)",
        "#F4F0FA", "#6A3D9A",
    )
    draw_box(
        5.20, 2.30, 4.45, 1.68,
        "3B. Analisis Komparatif 5 Dimensi Arsitektur",
        "• Dimensi 1: Proteksi Kernel & Memory Safety\n"
        "• Dimensi 2: Access Control & Mitigasi Privilege Escalation\n"
        "• Dimensi 3: Full-Disk Encryption & Hardware Root of Trust\n"
        "• Dimensi 4 & 5: Sandboxing Aplikasi & Manajemen Patch",
        "#F0F6EE", "#2E7D32",
    )

    draw_arrow(2.58, 2.22, 3.8, 1.68)
    draw_arrow(7.42, 2.22, 6.2, 1.68)

    # Row 4: Synthesis
    draw_box(
        1.10, 0.25, 7.80, 1.32,
        "4. Sintesis Temuan, Analisis Trade-off & Rekomendasi Skenario",
        "Integrasi profil risiko empiris (CVE/CVSS/CWE/KEV) dengan desain arsitektur keamanan\n"
        "untuk menghasilkan matriks rekomendasi bagi pengguna umum, pengembang, dan enterprise.",
        "#F3F4F6", "#374151",
    )

    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig1_methodology_flow.png", bbox_inches="tight", dpi=300)
    plt.close(fig)


def generate_fig2_cve_cvss(stats: dict[str, Any]) -> None:
    """Render Figure 2: CVE counts by CVSS severity and mean/median scores."""
    cohorts = stats["cohorts"]
    win = cohorts["windows_11_core"]
    mac = cohorts["macos_core"]
    ubu = cohorts["ubuntu_2604_core"]

    severities = ["Low", "Medium", "High", "Critical", "Unscored"]
    sev_labels_id = ["Rendah\n(0,1–3,9)", "Sedang\n(4,0–6,9)", "Tinggi\n(7,0–8,9)", "Kritis\n(9,0–10,0)", "Belum Dinilai\n(NVD Queue)"]

    win_vals = [win["severity_distribution"][s]["count"] for s in severities]
    mac_vals = [mac["severity_distribution"][s]["count"] for s in severities]
    ubu_vals = [ubu["severity_distribution"][s]["count"] for s in severities]

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(13.2, 5.1), dpi=300,
        gridspec_kw={"width_ratios": [1.8, 1.2], "wspace": 0.22},
    )

    x = np.arange(len(severities))
    width = 0.26

    bars_w = ax1.bar(x - width, win_vals, width, label=f"Windows 11 Pro Core (N={fmt_int(win['total_cves'])})", color=OS_COLORS["windows"])
    bars_m = ax1.bar(x, mac_vals, width, label=f"macOS Core 26/27 (N={fmt_int(mac['total_cves'])})", color=OS_COLORS["macos"])
    bars_u = ax1.bar(x + width, ubu_vals, width, label=f"Ubuntu 26.04 Core (N={fmt_int(ubu['total_cves'])})", color=OS_COLORS["ubuntu"])

    for bars in (bars_w, bars_m, bars_u):
        for bar in bars:
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2.0,
                h + 45,
                fmt_int(int(h)),
                ha="center", va="bottom", fontsize=8.3, fontweight="bold", color="#222222",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(sev_labels_id, fontsize=9.2)
    ax1.set_ylabel("Jumlah CVE (Komponen Inti OS)", fontweight="bold")
    ax1.set_title("(a) Distribusi Tingkat Keparahan CVSS", pad=10)
    ax1.set_ylim(0, 3550)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#DDDDDD")

    # Panel (b): Mean & Median CVSS comparison
    os_names = ["Win 11\nCore", "macOS\nCore", "Ubuntu 26.04\nCore (+Kernel)", "Ubuntu 26.04\n(Userland)"]
    ubu_usr = cohorts["ubuntu_2604_userland"]
    means = [win["cvss_mean"], mac["cvss_mean"], ubu["cvss_mean"], ubu_usr["cvss_mean"]]
    medians = [win["cvss_median"], mac["cvss_median"], ubu["cvss_median"], ubu_usr["cvss_median"]]

    x2 = np.arange(len(os_names))
    w2 = 0.36
    b_mean = ax2.bar(x2 - w2 / 2 - 0.02, means, w2, label="Rata-rata (Mean)", color="#3B5B92")
    b_med = ax2.bar(x2 + w2 / 2 + 0.02, medians, w2, label="Median", color="#E69F00")

    for bar in b_mean:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0 - 0.03,
            h + 0.14,
            fmt_dec(h, 2),
            ha="center", va="bottom", fontsize=8.2, fontweight="bold", color="#1E355E",
        )
    for bar in b_med:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0 + 0.03,
            h + 0.14,
            fmt_dec(h, 2),
            ha="center", va="bottom", fontsize=8.2, fontweight="bold", color="#7A4F00",
        )

    ax2.set_xticks(x2)
    ax2.set_xticklabels(os_names, fontsize=9.0)
    ax2.set_ylabel("Skor CVSS (Skala 0,1–10,0)", fontweight="bold")
    ax2.set_title("(b) Skor Rata-rata & Median CVSS", pad=10)
    ax2.set_ylim(0, 9.7)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#DDDDDD")

    fig.suptitle(
        "Perbandingan Profil Kerentanan dan Keparahan CVSS (1 Des 2025 – 6 Des 2026)",
        fontsize=12.8, fontweight="bold", y=0.99,
    )
    fig.savefig(FIGURES_DIR / "fig2_cve_cvss_comparison.png", bbox_inches="tight", dpi=300)
    plt.close(fig)


def generate_fig3_cwe_distribution(stats: dict[str, Any]) -> None:
    """Render Figure 3: Top 5 CWE per OS and CWE weakness family shares."""
    cohorts = stats["cohorts"]
    panels = [
        ("Windows 11 Pro Core\n(N_CWE = 3.423)", cohorts["windows_11_core"], OS_COLORS["windows"]),
        ("macOS Core (26 & 27)\n(N_CWE = 1.068)", cohorts["macos_core"], OS_COLORS["macos"]),
        ("Ubuntu 26.04 Core\n(N_CWE = 2.398)", cohorts["ubuntu_2604_core"], OS_COLORS["ubuntu"]),
    ]

    fig = plt.figure(figsize=(14.4, 7.6), dpi=300)
    gs = fig.add_gridspec(2, 3, height_ratios=[1.15, 0.95], hspace=0.46, wspace=0.82)

    # Top row: Top 5 CWE horizontal bars per OS
    for idx, (title, cdata, color) in enumerate(panels):
        ax = fig.add_subplot(gs[0, idx])
        top5 = cdata["top_10_cwes"][:5][::-1]
        labels = [CWE_SHORT_ID.get(item["cwe_id"], item["cwe_id"]) for item in top5]
        counts = [item["count"] for item in top5]
        pcts = [item["pct_of_cwe_classified"] for item in top5]

        y = np.arange(len(top5))
        bars = ax.barh(y, counts, height=0.60, color=color, alpha=0.92)
        max_c = max(counts) if counts else 1
        ax.set_xlim(0, max_c * 1.48)
        for bar, cnt, pct in zip(bars, counts, pcts):
            ax.text(
                bar.get_width() + max_c * 0.03,
                bar.get_y() + bar.get_height() / 2,
                f"{fmt_int(cnt)} ({fmt_dec(pct, 1)}%)",
                va="center", ha="left", fontsize=8.1, fontweight="bold", color="#222222",
            )
        ax.set_yticks(y)
        ax.set_yticklabels(labels, fontsize=8.3)
        ax.set_xlabel("Jumlah CVE", fontsize=9.2)
        ax.set_title(title, fontsize=10.3, fontweight="bold", pad=8)
        ax.grid(axis="x", linestyle="--", alpha=0.35)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    # Bottom row spanning all 3 columns: CWE weakness family percentage comparison
    ax_fam = fig.add_subplot(gs[1, :])
    fam_keys = [
        "Memory Safety & Corruption",
        "Access Control & Privilege",
        "Concurrency & Synchronization",
        "Other Logic / Input / Crypto",
    ]
    fam_labels_id = [
        "Keamanan Memori\n(Memory Safety)",
        "Kontrol Akses &\nHak Istimewa",
        "Konkurensi &\nSinkronisasi",
        "Logika, Input &\nKriptografi Lainnya",
    ]
    comp_cohorts = [
        ("Windows 11 Core", cohorts["windows_11_core"], OS_COLORS["windows"]),
        ("macOS Core (26 & 27)", cohorts["macos_core"], OS_COLORS["macos"]),
        ("Ubuntu 26.04 Core (+Kernel)", cohorts["ubuntu_2604_core"], OS_COLORS["ubuntu"]),
        ("Ubuntu 26.04 (Userland Saja)", cohorts["ubuntu_2604_userland"], "#CC79A7"),
    ]

    x = np.arange(len(fam_keys))
    w = 0.20
    offsets = [-1.5 * w, -0.5 * w, 0.5 * w, 1.5 * w]
    for offset, (lbl, cdata, col) in zip(offsets, comp_cohorts):
        vals = [cdata["cwe_family_distribution"].get(fk, {}).get("pct_of_cwe_classified", 0.0) for fk in fam_keys]
        bars = ax_fam.bar(x + offset, vals, w, label=lbl, color=col)
        for bar, val in zip(bars, vals):
            ax_fam.text(
                bar.get_x() + bar.get_width() / 2,
                val + 1.2,
                f"{fmt_dec(val, 1)}%",
                ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#222222",
            )

    ax_fam.set_xticks(x)
    ax_fam.set_xticklabels(fam_labels_id, fontsize=9.4)
    ax_fam.set_ylabel("Persentase CVE Terklasifikasi CWE (%)", fontweight="bold")
    ax_fam.set_title(
        "Perbandingan Proporsi Keluarga Kelemahan CWE (Persentase terhadap CVE Memiliki CWE Valid)",
        fontsize=10.8, fontweight="bold", pad=10,
    )
    ax_fam.set_ylim(0, 92)
    ax_fam.grid(axis="y", linestyle="--", alpha=0.35)
    ax_fam.spines["top"].set_visible(False)
    ax_fam.spines["right"].set_visible(False)
    ax_fam.legend(loc="upper right", ncol=2, frameon=True, facecolor="white", edgecolor="#DDDDDD")

    fig.suptitle(
        "Distribusi Kategori Kelemahan Dominan (CWE) per Sistem Operasi",
        fontsize=13.0, fontweight="bold", y=0.98,
    )
    fig.savefig(FIGURES_DIR / "fig3_cwe_distribution.png", bbox_inches="tight", dpi=300)
    plt.close(fig)


def generate_fig4_cisa_kev(stats: dict[str, Any]) -> None:
    """Render Figure 4: CISA KEV active exploitation counts and severity breakdown."""
    cohorts = stats["cohorts"]
    top_vendors = stats["metadata"]["cisa_kev_added_in_period_top_vendors"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.8), dpi=300, gridspec_kw={"width_ratios": [1.35, 1.0]})

    # Panel (a): Core OS KEV vs Sub-cohort 2026 & Vendor-wide KEV added in period
    labels = ["Windows 11\n(Microsoft)", "macOS\n(Apple)", "Ubuntu 26.04\n(Linux Kernel/OS)"]
    core_kev = [
        cohorts["windows_11_core"]["cisa_kev_count"],
        cohorts["macos_core"]["cisa_kev_count"],
        cohorts["ubuntu_2604_core"]["cisa_kev_count"],
    ]
    sub26_kev = [
        cohorts["windows_11_26h2"]["cisa_kev_count"],
        cohorts["macos_27_golden_gate"]["cisa_kev_count"],
        cohorts["ubuntu_2604_userland"]["cisa_kev_count"],
    ]
    vendor_kev = [
        top_vendors.get("Microsoft", 0),
        top_vendors.get("Apple", 0),
        top_vendors.get("Linux", 0),
    ]

    x = np.arange(len(labels))
    w = 0.25
    b1 = ax1.bar(x - w, core_kev, w, label="Inti OS 12 Bulan (Dataset Studi)", color="#D55E00")
    b2 = ax1.bar(x, sub26_kev, w, label="Sub-kohort 26H2 / macOS 27 / Userland", color="#E69F00")
    b3 = ax1.bar(x + w, vendor_kev, w, label="Total KEV Vendor Ditambahkan (Semua Produk/Tahun)", color="#56B4E9")

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                h + 0.8,
                fmt_int(int(h)),
                ha="center", va="bottom", fontsize=8.8, fontweight="bold", color="#222222",
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=9.4)
    ax1.set_ylabel("Jumlah Kerentanan (CISA KEV)", fontweight="bold")
    ax1.set_title("(a) Perbandingan Kerentanan Tereksploitasi Aktif", pad=10)
    ax1.set_ylim(0, 50)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="upper right", fontsize=8.3, frameon=True, facecolor="white", edgecolor="#DDDDDD")

    # Panel (b): CVSS severity breakdown of the Core OS KEV vulnerabilities
    os_keys = [
        ("Windows 11 Core\n(N_KEV = 13)", cohorts["windows_11_core"]["cisa_kev_entries"]),
        ("macOS Core\n(N_KEV = 6)", cohorts["macos_core"]["cisa_kev_entries"]),
        ("Ubuntu 26.04 Core\n(N_KEV = 5)", cohorts["ubuntu_2604_core"]["cisa_kev_entries"]),
    ]
    sev_order = [("Medium", "Sedang (4,0–6,9)", "#F0E442"), ("High", "Tinggi (7,0–8,9)", "#E69F00"), ("Critical", "Kritis (9,0–10,0)", "#C0392B")]

    x2 = np.arange(len(os_keys))
    bottoms = np.zeros(len(os_keys))
    for sev_en, sev_id, col in sev_order:
        vals = np.array([sum(1 for e in entries if e["cvss_severity"] == sev_en) for _, entries in os_keys])
        bars = ax2.bar(x2, vals, width=0.50, bottom=bottoms, label=sev_id, color=col, edgecolor="#333333", linewidth=0.6)
        for i, v in enumerate(vals):
            if v > 0:
                ax2.text(
                    x2[i], bottoms[i] + v / 2.0,
                    str(v), ha="center", va="center", fontsize=9.5, fontweight="bold",
                    color="#111111" if sev_en != "Critical" else "white",
                )
        bottoms += vals

    for i, (_, entries) in enumerate(os_keys):
        ax2.text(x2[i], len(entries) + 0.35, f"Total: {len(entries)}", ha="center", va="bottom", fontsize=9.0, fontweight="bold")

    ax2.set_xticks(x2)
    ax2.set_xticklabels([k for k, _ in os_keys], fontsize=9.1)
    ax2.set_ylabel("Jumlah Entri KEV per Keparahan CVSS", fontweight="bold")
    ax2.set_title("(b) Keparahan CVSS pada KEV Inti OS", pad=10)
    ax2.set_ylim(0, 15.8)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper right", fontsize=8.4, frameon=True, facecolor="white", edgecolor="#DDDDDD")

    fig.suptitle(
        "Analisis Kerentanan Aktif Tereksploitasi pada Katalog CISA KEV (Versi 2026.12.04)",
        fontsize=12.6, fontweight="bold", y=1.01,
    )
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig4_cisa_kev_comparison.png", bbox_inches="tight", dpi=300)
    plt.close(fig)


def main() -> None:
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    configure_style()
    stats = json.loads(STATS_PATH.read_text(encoding="utf-8"))

    generate_fig1_methodology_flow(stats)
    generate_fig2_cve_cvss(stats)
    generate_fig3_cwe_distribution(stats)
    generate_fig4_cisa_kev(stats)

    print("=== FIGURES GENERATED (300 DPI) ===", flush=True)
    for png in sorted(FIGURES_DIR.glob("*.png")):
        print(f"  {png.name}: {png.stat().st_size / 1024:.1f} KB", flush=True)


if __name__ == "__main__":
    main()

