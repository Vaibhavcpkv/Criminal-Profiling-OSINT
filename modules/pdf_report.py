"""
OSINT Profiler — PDF Report Generator v4.0
Premium design: no blank pages, embedded TOC, consolidated sources, left-accent headers.
"""

import datetime as _dt
import os
import re
from collections import Counter, defaultdict
from datetime import datetime
from math import cos, radians, sin
from pathlib import Path
from urllib.parse import urlparse
from xml.sax.saxutils import escape as _xml_escape

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
from matplotlib.patches import Wedge
from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    HRFlowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.db import SessionLocal
from app.models import Finding, Suspect
from modules.entity_extractor import extract_from_findings
from utils.dark_web_utils import DARK_WEB_SOURCES, extract_onion_address, is_dark_web_finding

# ─────────────────────────────────────────────────────────────────────────────
# Font Registration
# ─────────────────────────────────────────────────────────────────────────────
_WINDIR = Path(os.environ.get("WINDIR", "C:/Windows"))
_FONTS_DIR = _WINDIR / "Fonts"
_FONT_OK = False


def _register_fonts():
    global _FONT_OK
    if _FONT_OK:
        return
    try:
        pdfmetrics.registerFont(TTFont("AppFont", str(_FONTS_DIR / "arial.ttf")))
        pdfmetrics.registerFont(TTFont("AppFont-Bold", str(_FONTS_DIR / "arialbd.ttf")))
        pdfmetrics.registerFont(TTFont("AppMono", str(_FONTS_DIR / "cour.ttf")))
        _FONT_OK = True
    except Exception:
        _FONT_OK = False


_register_fonts()
_BF = "AppFont" if _FONT_OK else "Helvetica"
_BBF = "AppFont-Bold" if _FONT_OK else "Helvetica-Bold"
_BMF = "AppMono" if _FONT_OK else "Courier"


# ─────────────────────────────────────────────────────────────────────────────
# Paths & Spacing
# ─────────────────────────────────────────────────────────────────────────────
_REPORTS_DIR = Path(__file__).parent.parent / "reports"
_CHART_DIR = Path(__file__).parent / "_chart_cache"

SP_XS = 0.07 * inch
SP_SM = 0.12 * inch
SP_MD = 0.20 * inch
SP_LG = 0.32 * inch


# ─────────────────────────────────────────────────────────────────────────────
# Color Palette
# ─────────────────────────────────────────────────────────────────────────────
C_CREAM = HexColor("#FAF8F5")
C_SAGE = HexColor("#7A9E87")
C_DARK_SAGE = HexColor("#3D6B4F")  # richer, deeper green
C_ACCENT = HexColor("#5BA07A")  # lighter accent for left-stripes
C_DARK = HexColor("#1E1E1E")
C_MID = HexColor("#777777")
C_LIGHT_BG = HexColor("#F0EDE8")
C_RULE = HexColor("#D8D4CE")
C_WHITE = colors.white
C_CRITICAL = HexColor("#C0392B")
C_HIGH_C = HexColor("#E67E22")
C_MEDIUM_C = HexColor("#D4AC0D")
C_LOW_C = HexColor("#27AE60")
C_DARK_WEB = HexColor("#7A0000")


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def _esc(s) -> str:
    s = str(s or "")
    s = "".join(c for c in s if ord(c) < 0x10000 and not (0xE000 <= ord(c) <= 0xF8FF))
    return _xml_escape(s)


_FRIENDLY_LABELS = {
    "phone_country": "Country Code",
    "phone_local": "Local Number",
    "phone_international": "Intl Format",
    "phone_e164": "E.164 Format",
    "phone_carrier": "Carrier",
    "phone_type": "Line Type",
    "phone_region": "Region",
    "phone_country_code": "Country",
    "phone_timezone": "Timezone",
    "phone_summary": "Phone Summary",
    "phone_validity": "Validity",
    "phone_report": "Phone Report",
    "phone_social_hint": "Social Link",
    "phone_web_mention": "Web Mention",
    "phone_fraud_score": "Fraud Score",
    "phone_voip": "VoIP Detection",
    "phone_prepaid": "Prepaid",
    "phone_active": "Active Status",
    "phone_owner": "Owner Name",
    "phone_leaked": "Data Leak",
    "phone_hlr": "HLR Lookup",
    "ip_hostname": "Hostname",
    "ip_city": "City",
    "ip_region": "Region",
    "ip_country": "Country",
    "ip_org": "Organization / ISP",
    "ip_timezone": "Timezone",
    "ip_vpn_flag": "VPN Detected",
    "ip_tor_flag": "Tor Exit Node",
    "ip_abuse_score": "Abuse Score",
    "ip_total_reports": "Abuse Reports",
    "ip_last_reported": "Last Reported",
    "open_port": "Open Port",
    "vulnerability": "CVE",
    "resolved_ip": "Resolved IP",
    "email_web_mention": "Web Mention",
    "ip_web_mention": "Web Mention",
    "domain_web_mention": "Web Mention",
    "username_web_mention": "Web Mention",
    "username_presence": "Profile Found",
    "twitter_display_name": "Display Name",
    "twitter_bio": "Bio",
    "twitter_location": "Location",
    "twitter_joined": "Joined",
    "twitter_followers": "Followers",
    "twitter_tweet": "Tweet",
    "reddit_karma": "Total Karma",
    "reddit_account_created": "Created",
    "reddit_post": "Post",
    "github_name": "Name",
    "github_bio": "Bio",
    "github_location": "Location",
    "github_public_repos": "Public Repos",
    "github_followers": "Followers",
    "github_following": "Following",
    "github_company": "Company",
    "github_blog": "Blog",
    "github_email": "Email",
    "github_twitter_username": "Twitter",
    "github_account_created": "Created",
    "github_html_url": "Profile URL",
    "github_repo": "Repository",
    "data_breach": "Data Breach",
    "email_mx": "MX Record",
    "email_domain_age": "Domain Age",
    "dark_web_mention": "Dark Web Mention",
    "paste_mention": "Paste Mention",
    "image_metadata": "Image Metadata",
    "image_exif_gps": "GPS Location",
    "image_exif_device": "Camera / Device",
    "image_exif_timestamp": "Date Captured",
    "image_hash": "Perceptual Hash",
    "image_reverse_match": "Reverse Match",
    "image_visual_match": "Visual Match",
    "image_exact_match": "Exact Match",
    "image_image_source": "Image Source",
    "image_knowledge_graph": "Knowledge Graph",
    "image_web_entity": "Web Entity",
    "image_web_page_match": "Web Page Match",
    "image_full_image_match": "Full Image Match",
    "image_best_guess_label": "Best Guess",
    "image_face_detected": "Face Detected",
    "image_landmark": "Landmark",
    "image_detected_object": "Detected Object",
    "image_image_label": "Image Label",
    "image_safe_search_flag": "Safe Search",
    "image_tineye_match": "TinEye Match",
    "image_tineye_summary": "TinEye Summary",
    "image_face_attribute": "Face Analysis",
    "image_related": "Related Content",
    "image_engine_error": "Engine Error",
    "image_match": "Image Match",
    "web_entity": "Web Entity",
    "web_page_match": "Web Page Match",
    "full_image_match": "Full Image Match",
    "best_guess_label": "Best Guess",
    "face_detected": "Face Detected",
    "landmark": "Landmark",
    "detected_object": "Detected Object",
    "image_label": "Image Label",
    "safe_search_flag": "Safe Search",
    "tineye_match": "TinEye Match",
    "tineye_summary": "TinEye Summary",
    "knowledge_graph": "Knowledge Graph",
    "visual_match": "Visual Match",
    "exact_match": "Exact Match",
    "image_source": "Image Source",
    "site_match": "Site Match",
    "similar": "Similar Image",
    "browser_link": "Browser Link",
    "ai_detection": "AI Detection",
    "ai_detection_caveat": "AI Notice",
    "ai_detection_signal": "AI Signal",
    "ela_analysis": "ELA",
    "ela_note": "ELA Note",
    "ocr_text": "OCR Text",
    "ocr_email": "OCR Email",
    "ocr_url": "OCR URL",
    "ocr_phone": "OCR Phone",
    "stegano_analysis": "Stegano Analysis",
    "stegano_alert": "Stegano Alert",
    "geo_coordinates": "GPS Coordinates",
    "geo_address": "Address",
    "geo_place": "Place Name",
    "geo_visual": "Visual Geo",
    "geo_visual_alt": "Visual Geo (Alt)",
    "face_match_result": "Face Match",
    "face_match_positive": "Face Match +",
    "face_match_negative": "Face Match -",
    "email_match": "Email Correlation",
    "phone_match": "Phone Correlation",
    "username_match": "Username Correlation",
    "location_match": "Location Correlation",
    "bio_match": "Bio Similarity",
}


def _humanize_type(t: str) -> str:
    return _FRIENDLY_LABELS.get(t, (t or "unknown").replace("_", " ").title())


def _extra_json_snippet(extra_json, max_pairs: int = 3) -> str:
    """Return a compact text snippet from extra_json for PDF cells."""
    if not extra_json or not isinstance(extra_json, dict):
        return ""
    _SKIP = {"alert", "stegano_extracted", "metadata_alerts", "_auth_error"}
    parts = []
    for k, v in extra_json.items():
        if k.startswith("_") or k in _SKIP:
            continue
        if isinstance(v, (list, dict)):
            continue
        sv = str(v)
        if len(sv) > 80:
            sv = sv[:77] + "..."
        label = k.replace("_", " ").title()
        parts.append(f"{label}: {sv}")
        if len(parts) >= max_pairs:
            break
    return "  |  ".join(parts)


def _safe_filename(s: str) -> str:
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(s or "unknown"))


def _source_category(name: str) -> str:
    n = (name or "").lower()
    if any(
        x in n
        for x in (
            "twitter",
            "reddit",
            "instagram",
            "facebook",
            "tiktok",
            "snapchat",
            "sherlock",
            "twitch",
            "discord",
            "telegram",
            "youtube",
            "pinterest",
            "tumblr",
            "vk",
            "mastodon",
        )
    ):
        return "social"
    if any(
        x in n
        for x in ("hibp", "breach", "leakcheck", "dehashed", "haveibeenpwned", "intelx", "paste")
    ):
        return "breach"
    if any(ds in n for ds in DARK_WEB_SOURCES):
        return "darkweb"
    if any(
        x in n
        for x in (
            "shodan",
            "dns",
            "ip ",
            "whois",
            "virustotal",
            "urlscan",
            "censys",
            "web search",
            "abuseipdb",
        )
    ):
        return "infra"
    if any(x in n for x in ("linkedin", "github")):
        return "professional"
    if any(
        x in n
        for x in (
            "exif",
            "image hash",
            "yandex",
            "google lens",
            "google vision",
            "tineye",
            "face analysis",
            "ela",
            "ocr",
            "ai detection",
            "steganography",
            "geolocation",
            "face match",
        )
    ):
        return "image_recon"
    return "other"


def _source_color_hex(name: str) -> str:
    return {
        "social": "#5B8C6E",
        "breach": "#C0572B",
        "darkweb": "#7A0000",
        "infra": "#1A6EA8",
        "professional": "#5A2D82",
        "image_recon": "#4A90A4",
        "other": "#7A7A7A",
    }[_source_category(name)]


def _cat_label(name: str) -> str:
    _LABELS = {
        "darkweb": "Dark Web",
        "image_recon": "Image Recon",
    }
    raw = _source_category(name)
    return _LABELS.get(raw, raw.title())


# ─────────────────────────────────────────────────────────────────────────────
# Threat Score  — identical to GUI in main_window.py
# ─────────────────────────────────────────────────────────────────────────────
def _compute_threat_score(findings) -> int:
    _ph_re = re.compile(r"^\+?\d[\d\s\-\(\)\.]{5,18}\d$")
    dw = len({(f.value or "")[:100] for f in findings if is_dark_web_finding(f) and f.value})
    br = len(
        {(f.value or "")[:60] for f in findings if "data_breach" in (f.type or "") and f.value}
    )
    pa = len({(f.value or "")[:80] for f in findings if "paste" in (f.type or "") and f.value})
    em = len(
        {
            (f.value or "").strip().lower()
            for f in findings
            if "email" in (f.type or "") and "@" in (f.value or "")
        }
    )
    ph = len(
        {
            (f.value or "").strip()
            for f in findings
            if "phone" in (f.type or "") and _ph_re.match((f.value or "").strip())
        }
    )
    _DIRECT = {
        "Twitter",
        "Reddit",
        "GitHub",
        "Instagram",
        "Snapchat",
        "Telegram",
        "Discord",
        "Twitch",
        "LinkedIn",
        "Pinterest",
    }
    dp = len(
        {f.source_name for f in findings if f.source_name in _DIRECT and f.confidence == "high"}
    )
    sh = sum(1 for f in findings if (f.type or "") == "username_presence")
    ho = sum(1 for f in findings if (f.type or "") == "site_registration")
    raw = (
        min(dw, 4) * 25
        + min(br, 6) * 15
        + min(pa, 6) * 8
        + min(ph, 3) * 10
        + min(em, 4) * 5
        + min(dp, 10) * 3
        + min(sh, 50) * 0.2
        + min(ho, 40) * 0.25
    )
    return min(100, int(raw))


def _risk_label_for(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    if score >= 45:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def _risk_color_hex(score: int) -> str:
    if score >= 70:
        return "#C0392B"
    if score >= 45:
        return "#E67E22"
    if score >= 20:
        return "#D4AC0D"
    return "#27AE60"


# ─────────────────────────────────────────────────────────────────────────────
# Matplotlib base config
# ─────────────────────────────────────────────────────────────────────────────
def _rc():
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "axes.facecolor": "#FAF8F5",
            "figure.facecolor": "#FAF8F5",
            "text.color": "#1E1E1E",
            "axes.labelcolor": "#555555",
            "xtick.color": "#888888",
            "ytick.color": "#1E1E1E",
        }
    )


def _save_chart(fig, name: str):
    path = None
    try:
        _CHART_DIR.mkdir(parents=True, exist_ok=True)
        path = str(_CHART_DIR / f"{name}.png")
        fig.savefig(path, dpi=140, bbox_inches="tight", facecolor=fig.get_facecolor())
        plt.close(fig)
        if os.path.getsize(path) < 64:
            os.unlink(path)
            return None
        return path
    except Exception as exc:
        print(f"[CHART] {name} failed: {exc}")
        plt.close(fig)
        if path and os.path.exists(path):
            try:
                os.unlink(path)
            except:
                pass
        return None


def _make_image(path, width, height):
    if not path or not os.path.isfile(path) or os.path.getsize(path) < 64:
        return None
    try:
        return Image(path, width=width, height=height)
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# CHART 1: Threat Gauge
# ─────────────────────────────────────────────────────────────────────────────
def _chart_gauge(score: int):
    _rc()
    fig, ax = plt.subplots(figsize=(4.4, 3.0))
    fig.patch.set_facecolor("#FAF8F5")
    ax.set_facecolor("#FAF8F5")
    ax.set_aspect("equal")
    ax.axis("off")

    # Background track
    ax.add_patch(
        Wedge((0, 0), 1.0, 0, 180, width=0.40, facecolor="#E8E5E0", edgecolor="white", linewidth=3)
    )

    # 4 risk zones
    zones = [
        (0, 20, "#27AE60", "LOW"),
        (20, 45, "#D4AC0D", "MED"),
        (45, 70, "#E67E22", "HIGH"),
        (70, 100, "#C0392B", "CRIT"),
    ]
    for lo, hi, clr, label in zones:
        a_start = 180 - hi * 180 / 100
        a_end = 180 - lo * 180 / 100
        ax.add_patch(
            Wedge(
                (0, 0),
                1.0,
                a_start,
                a_end,
                width=0.40,
                facecolor=clr,
                edgecolor="white",
                linewidth=2.5,
            )
        )
        mid_ang = radians((a_start + a_end) / 2)
        ax.text(
            0.76 * cos(mid_ang),
            0.76 * sin(mid_ang),
            label,
            ha="center",
            va="center",
            fontsize=5.8,
            fontweight="bold",
            color="white",
            alpha=0.95,
            zorder=6,
        )

    # Inner white face
    ax.add_patch(plt.Circle((0, 0), 0.60, color="#FAF8F5", zorder=4))

    # Tick marks
    for val, lbl in [(0, "0"), (25, ""), (50, "50"), (75, ""), (100, "100")]:
        ang = radians(180 - val * 180 / 100)
        ax.plot(
            [0.98 * cos(ang), 1.04 * cos(ang)],
            [0.98 * sin(ang), 1.04 * sin(ang)],
            color="white",
            lw=1.5,
            zorder=7,
        )
        if lbl:
            ax.text(
                1.15 * cos(ang),
                1.15 * sin(ang),
                lbl,
                ha="center",
                va="center",
                fontsize=6,
                color="#777777",
            )

    # Needle
    needle_ang = radians(180 - score * 180 / 100)
    ax.plot(
        [0, 0.62 * cos(needle_ang)],
        [0, 0.62 * sin(needle_ang)],
        color="#1A1A1A",
        linewidth=2.8,
        solid_capstyle="round",
        zorder=8,
    )
    ax.plot(
        [0, -0.10 * cos(needle_ang)],
        [0, -0.10 * sin(needle_ang)],
        color="#1A1A1A",
        linewidth=4.0,
        solid_capstyle="round",
        zorder=8,
    )
    ax.add_patch(plt.Circle((0, 0), 0.055, color="#1A1A1A", zorder=9))
    ax.add_patch(plt.Circle((0, 0), 0.028, color="#FAF8F5", zorder=10))

    # Score labels
    score_clr = _risk_color_hex(score)
    ax.text(
        0,
        -0.05,
        str(score),
        ha="center",
        va="top",
        fontsize=30,
        fontweight="bold",
        color=score_clr,
        zorder=11,
    )
    ax.text(
        0,
        -0.24,
        f"{_risk_label_for(score)} RISK",
        ha="center",
        va="top",
        fontsize=7.5,
        fontweight="bold",
        color="#555555",
        zorder=11,
    )
    ax.text(
        0,
        -0.36,
        "THREAT SCORE / 100",
        ha="center",
        va="top",
        fontsize=5.8,
        color="#AAAAAA",
        zorder=11,
    )

    ax.set_xlim(-1.35, 1.35)
    ax.set_ylim(-0.48, 1.32)
    plt.subplots_adjust(left=0.01, right=0.99, top=0.99, bottom=0.01)
    return _save_chart(fig, "gauge")


# ─────────────────────────────────────────────────────────────────────────────
# CHART 2: Confidence Donut
# ─────────────────────────────────────────────────────────────────────────────
def _chart_donut(high: int, medium: int, low: int):
    _rc()
    pairs = [
        (v, l, c)
        for v, l, c in [
            (high, "High", "#27AE60"),
            (medium, "Medium", "#E67E22"),
            (low, "Low", "#888888"),
        ]
        if v > 0
    ]
    if not pairs:
        pairs = [(1, "None", "#CCCCCC")]

    vals = [p[0] for p in pairs]
    labels = [p[1] for p in pairs]
    clrs = [p[2] for p in pairs]
    total = sum(vals)

    fig, ax = plt.subplots(figsize=(3.6, 3.2))
    fig.patch.set_facecolor("#FAF8F5")
    ax.set_facecolor("#FAF8F5")

    wedges, _ = ax.pie(
        vals,
        wedgeprops={"width": 0.50, "edgecolor": "white", "linewidth": 3},
        colors=clrs,
        startangle=90,
        counterclock=False,
    )

    # % labels on each slice
    for i, (w, v) in enumerate(zip(wedges, vals)):
        pct = v * 100 / total
        mid_ang = radians((w.theta1 + w.theta2) / 2)
        if pct >= 10:
            ax.text(
                0.66 * cos(mid_ang),
                0.66 * sin(mid_ang),
                f"{pct:.0f}%",
                ha="center",
                va="center",
                fontsize=9,
                fontweight="bold",
                color="white",
                zorder=10,
            )
        elif pct > 0:
            rx_in = 0.78 * cos(mid_ang)
            ry_in = 0.78 * sin(mid_ang)
            rx_out = 1.05 * cos(mid_ang)
            ry_out = 1.05 * sin(mid_ang)
            ax.annotate(
                f"{pct:.0f}%",
                xy=(rx_in, ry_in),
                xytext=(rx_out, ry_out),
                fontsize=7.5,
                fontweight="bold",
                color=clrs[i],
                arrowprops=dict(arrowstyle="-", color=clrs[i], lw=0.8),
                ha="center",
                va="center",
            )

    # Center text
    ax.text(
        0,
        0.10,
        str(total),
        ha="center",
        va="center",
        fontsize=22,
        fontweight="bold",
        color="#1E1E1E",
    )
    ax.text(
        0,
        -0.13,
        "FINDINGS",
        ha="center",
        va="center",
        fontsize=7,
        fontweight="bold",
        color="#AAAAAA",
    )

    # Legend
    handles = [
        mpatches.Patch(color=c, label=f"{l}  {v}  ({v * 100 // total}%)")
        for (v, l, c) in zip(vals, labels, clrs)
    ]
    ax.legend(
        handles=handles,
        loc="lower center",
        ncol=len(pairs),
        fontsize=7.5,
        framealpha=0,
        bbox_to_anchor=(0.5, -0.06),
        handlelength=1.0,
        handleheight=0.85,
        columnspacing=0.8,
    )

    ax.set_xlim(-1.25, 1.25)
    ax.set_ylim(-1.25, 1.25)
    plt.tight_layout(pad=0.1)
    return _save_chart(fig, "donut")


# ─────────────────────────────────────────────────────────────────────────────
# CHART 3: Source Intelligence Bars
# ─────────────────────────────────────────────────────────────────────────────
def _chart_source_bars(source_counts: list):
    if not source_counts:
        return None
    _rc()
    sc = source_counts[:14]
    sources, counts = zip(*sc)
    clrs = [_source_color_hex(s) for s in sources]
    total = sum(counts)
    max_c = max(counts)

    h = min(5.2, max(2.4, len(sources) * 0.38))
    fig, ax = plt.subplots(figsize=(7.0, h))
    fig.patch.set_facecolor("#FAF8F5")
    ax.set_facecolor("#FAF8F5")

    ax.xaxis.grid(True, color="#E8E5E0", linewidth=0.6, linestyle="--", zorder=0)
    ax.set_axisbelow(True)

    ax.barh(
        range(len(sources)),
        counts,
        color=clrs,
        height=0.60,
        edgecolor="white",
        linewidth=1.0,
        zorder=3,
    )

    for i, cnt in enumerate(counts):
        pct = cnt * 100 / total
        offset = max_c * 0.012
        ax.text(
            cnt + offset,
            i,
            f"{cnt}  ({pct:.0f}%)",
            va="center",
            fontsize=8,
            fontweight="bold",
            color="#1E1E1E",
            zorder=4,
        )

    ax.set_yticks(range(len(sources)))
    ax.set_yticklabels(sources, fontsize=8.5, color="#1E1E1E")
    ax.invert_yaxis()
    ax.set_xlabel("Finding Count", fontsize=7.5, color="#888888", labelpad=4)
    ax.set_xlim(0, max_c * 1.30)
    ax.tick_params(axis="x", colors="#BBBBBB", labelsize=7)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color("#DDDDDD")

    # Category legend
    cat_map = {
        "Social": "#5B8C6E",
        "Breach": "#C0572B",
        "Dark Web": "#7A0000",
        "Infra": "#1A6EA8",
        "Professional": "#5A2D82",
        "Other": "#7A7A7A",
    }
    seen_cats = {}
    for s in sources:
        cat = _cat_label(s)
        if cat not in seen_cats:
            seen_cats[cat] = cat_map.get(cat, "#7A7A7A")
    if seen_cats:
        handles = [
            mpatches.Patch(facecolor=c, edgecolor="white", linewidth=0.5, label=l)
            for l, c in seen_cats.items()
        ]
        ax.legend(
            handles=handles,
            loc="lower right",
            fontsize=7,
            framealpha=0.92,
            fancybox=True,
            edgecolor="#DDDDDD",
            ncol=min(len(handles), 4),
            handlelength=0.9,
            handleheight=0.85,
            columnspacing=0.7,
        )

    plt.tight_layout(pad=0.5)
    return _save_chart(fig, "source_bars")


# ─────────────────────────────────────────────────────────────────────────────
# Style Factory
# ─────────────────────────────────────────────────────────────────────────────
def _make_styles() -> dict:
    ss = getSampleStyleSheet()

    def s(name, **kw):
        return ParagraphStyle(name, parent=ss["Normal"], **kw)

    return {
        "h1": s(
            "H1",
            fontSize=12,
            fontName=_BBF,
            textColor=C_WHITE,
            backColor=C_DARK_SAGE,
            spaceBefore=0,
            spaceAfter=4,
            borderPadding=(8, 14, 8, 14),
            leading=17,
        ),
        "h2": s(
            "H2",
            fontSize=10,
            fontName=_BBF,
            textColor=C_DARK_SAGE,
            spaceBefore=6,
            spaceAfter=3,
            leading=14,
        ),
        "h3": s(
            "H3",
            fontSize=9,
            fontName=_BBF,
            textColor=C_DARK_SAGE,
            spaceBefore=4,
            spaceAfter=2,
            leading=12,
        ),
        "body": s("Body", fontSize=9, fontName=_BF, textColor=C_DARK, spaceAfter=3, leading=13),
        "small": s("Small", fontSize=7.5, fontName=_BF, textColor=C_MID, spaceAfter=2, leading=11),
        "label": s(
            "Label", fontSize=7.5, fontName=_BBF, textColor=C_DARK_SAGE, spaceAfter=2, leading=11
        ),
        "mono": s(
            "Mono",
            fontSize=7.5,
            fontName=_BMF,
            textColor=C_DARK,
            spaceAfter=2,
            leading=11,
            wordWrap="LTR",
        ),
        "center": s(
            "Ctr",
            fontSize=8,
            fontName=_BF,
            textColor=C_MID,
            alignment=TA_CENTER,
            spaceAfter=3,
            leading=12,
        ),
        "bullet": s(
            "Bullet",
            fontSize=8.5,
            fontName=_BF,
            textColor=C_DARK,
            leftIndent=10,
            spaceAfter=3,
            leading=13,
        ),
        "narrative": s(
            "Narr",
            fontSize=9,
            fontName=_BF,
            textColor=C_DARK,
            leading=14,
            spaceAfter=0,
            leftIndent=0,
            rightIndent=0,
        ),
        "dw_h1": s(
            "DWH1",
            fontSize=12,
            fontName=_BBF,
            textColor=C_WHITE,
            backColor=C_DARK_WEB,
            alignment=TA_CENTER,
            spaceAfter=4,
            borderPadding=(8, 14, 8, 14),
            leading=17,
        ),
        "dw_h2": s(
            "DWH2",
            fontSize=10,
            fontName=_BBF,
            textColor=C_DARK_WEB,
            spaceBefore=5,
            spaceAfter=3,
            leading=14,
        ),
        "finding_val": s(
            "FVal", fontSize=8, fontName=_BF, textColor=C_DARK, leading=11, wordWrap="LTR"
        ),
        "conf_badge": s(
            "CBadge", fontSize=8, fontName=_BBF, textColor=C_DARK, alignment=TA_CENTER, leading=11
        ),
        "toc_entry": s(
            "TocE", fontSize=8.5, fontName=_BF, textColor=C_DARK, leading=12, spaceAfter=1
        ),
        "toc_num": s(
            "TocN",
            fontSize=8.5,
            fontName=_BBF,
            textColor=C_ACCENT,
            alignment=TA_CENTER,
            leading=12,
            spaceAfter=1,
        ),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Reusable Layout Helpers
# ─────────────────────────────────────────────────────────────────────────────
def _std_table(data, col_widths, header_bg=None):
    """Standard zebra table with clean LINEBELOW separators."""
    hbg = header_bg or C_DARK_SAGE
    t = Table(data, colWidths=col_widths, repeatRows=1)
    cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), hbg),
        ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
        ("FONTNAME", (0, 0), (-1, 0), _BBF),
        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
        ("ALIGN", (0, 0), (-1, 0), "LEFT"),
        ("FONTNAME", (0, 1), (-1, -1), _BF),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, C_RULE),
    ]
    for i in range(1, len(data)):
        bg = C_LIGHT_BG if i % 2 == 0 else C_WHITE
        cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
    t.setStyle(TableStyle(cmds))
    return t


def _callout_box(content_items: list, accent_color=None) -> Table:
    """
    Left-accent callout box. content_items = list of flowable-like objects (Paragraphs).
    Returns a Table that renders as a bordered callout.
    """
    ac = accent_color or C_ACCENT
    # Stack content into a nested table column
    inner = Table([[item] for item in content_items], colWidths=[6.55 * inch])
    inner.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    outer = Table([[Spacer(0.06 * inch, 1), inner]], colWidths=[0.06 * inch, 6.55 * inch])
    outer.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), ac),
                ("BACKGROUND", (1, 0), (1, -1), HexColor("#F5F2ED")),
                ("LEFTPADDING", (1, 0), (1, -1), 10),
                ("RIGHTPADDING", (1, 0), (1, -1), 10),
                ("TOPPADDING", (1, 0), (1, -1), 8),
                ("BOTTOMPADDING", (1, 0), (1, -1), 8),
                ("LEFTPADDING", (0, 0), (0, -1), 0),
                ("RIGHTPADDING", (0, 0), (0, -1), 0),
                ("TOPPADDING", (0, 0), (0, -1), 0),
                ("BOTTOMPADDING", (0, 0), (0, -1), 0),
                ("BOX", (0, 0), (-1, -1), 0.5, C_RULE),
            ]
        )
    )
    return outer


def _src_header(src_name: str, count: int) -> Table:
    """Source subsection header with colored left-border matching source category."""
    clr = HexColor(_source_color_hex(src_name))
    cat = _cat_label(src_name)
    left = Paragraph(
        f"<b>{_esc(src_name)}</b>",
        ParagraphStyle(
            "SH", fontName=_BBF, fontSize=9.5, textColor=HexColor("#1E1E1E"), leading=13
        ),
    )
    right = Paragraph(
        f"{count} finding(s)  ·  {cat}",
        ParagraphStyle(
            "SC", fontName=_BF, fontSize=8, textColor=C_MID, alignment=TA_RIGHT, leading=13
        ),
    )
    tbl = Table([[left, right]], colWidths=[5.2 * inch, 1.8 * inch])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), HexColor("#F0EDE8")),
                ("LINEBEFORE", (0, 0), (0, -1), 3.5, clr),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    return tbl


# ─────────────────────────────────────────────────────────────────────────────
# Header / Footer Canvas Callbacks
# ─────────────────────────────────────────────────────────────────────────────
def _make_canvas_callbacks(suspect_id: int, gen_time: str):
    def _draw(canvas_obj, doc):
        if doc.page == 1:
            return
        canvas_obj.saveState()
        W, H = letter
        m = 0.75 * inch

        # Top rule
        canvas_obj.setStrokeColor(C_ACCENT)
        canvas_obj.setLineWidth(0.6)
        canvas_obj.line(m, H - 0.62 * inch, W - m, H - 0.62 * inch)
        # Accent dot on left
        canvas_obj.setFillColor(C_DARK_SAGE)
        canvas_obj.circle(m, H - 0.62 * inch, 2, stroke=0, fill=1)

        canvas_obj.setFont(_BF, 7.5)
        canvas_obj.setFillColor(C_MID)
        canvas_obj.drawString(m + 6, H - 0.50 * inch, f"CASE-{suspect_id:04d}")
        canvas_obj.setFont(_BBF, 7.5)
        canvas_obj.setFillColor(C_DARK_SAGE)
        canvas_obj.drawCentredString(
            W / 2, H - 0.50 * inch, "CONFIDENTIAL \u2014 OSINT INTELLIGENCE REPORT"
        )
        canvas_obj.setFont(_BF, 7.5)
        canvas_obj.setFillColor(C_MID)
        canvas_obj.drawRightString(W - m, H - 0.50 * inch, f"Page {doc.page}")

        # Bottom rule
        canvas_obj.setStrokeColor(C_RULE)
        canvas_obj.setLineWidth(0.5)
        canvas_obj.line(m, 0.50 * inch, W - m, 0.50 * inch)
        canvas_obj.setFont(_BF, 6.5)
        canvas_obj.setFillColor(C_MID)
        canvas_obj.drawString(m, 0.36 * inch, f"Generated: {gen_time}")
        canvas_obj.drawRightString(W - m, 0.36 * inch, "OSINT Profiler v2.0")
        canvas_obj.restoreState()

    return _draw, _draw


# ═════════════════════════════════════════════════════════════════════════════
# PDFReportBuilder
# ═════════════════════════════════════════════════════════════════════════════
class PDFReportBuilder:
    def __init__(self, suspect_id: int, output_path: str):
        self.suspect_id = suspect_id
        self.output_path = output_path
        self._charts = {}
        self.styles = _make_styles()
        self.gen_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _img(self, key, w, h):
        return _make_image(self._charts.get(key), w, h)

    # ── Main entry point ──────────────────────────────────────────────────────
    def build(self) -> str:
        self._load_data()
        self._prerender_charts()
        on_page, _ = _make_canvas_callbacks(self.suspect_id, self.gen_time)

        doc = SimpleDocTemplate(
            self.output_path,
            pagesize=letter,
            leftMargin=0.75 * inch,
            rightMargin=0.75 * inch,
            topMargin=0.95 * inch,
            bottomMargin=0.72 * inch,
            title=f"OSINT Intelligence Report \u2014 {self.suspect.input_value}",
            author="OSINT Profiler v2.0",
        )

        story = []
        story += self._build_cover()  # cover + embedded TOC
        story += self._section_summary(1)
        story += self._section_data_landscape(2)
        story += self._section_findings(3)

        sec = 4
        dw_section = self._section_dark_web(sec)
        if dw_section:
            story += dw_section
            sec += 1

        story += self._section_appendix(sec)

        try:
            doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
        except Exception as exc:
            raise RuntimeError(f"PDF build failed: {exc}") from exc

        return self.output_path

    # ── Data loading ──────────────────────────────────────────────────────────
    def _load_data(self):
        db = SessionLocal()
        try:
            self.suspect = db.query(Suspect).filter(Suspect.id == self.suspect_id).first()
            if not self.suspect:
                raise ValueError(f"Suspect {self.suspect_id} not found")
            self.findings = (
                db.query(Finding)
                .filter(Finding.suspect_id == self.suspect_id)
                .order_by(Finding.captured_at.desc())
                .all()
            )
            if not self.findings:
                raise ValueError(f"No findings for suspect {self.suspect_id}")
        finally:
            db.close()

        self.dark_web_findings = [f for f in self.findings if is_dark_web_finding(f)]
        self.entities = extract_from_findings(self.findings)
        self.threat_score = _compute_threat_score(self.findings)
        self.risk_label = _risk_label_for(self.threat_score)

        conf_ctr = Counter((f.confidence or "low").lower() for f in self.findings)
        self.high_conf_count = conf_ctr.get("high", 0)
        self.med_conf_count = conf_ctr.get("medium", 0)
        self.low_conf_count = conf_ctr.get("low", 0)

        raw_src = Counter((f.source_name or "Unknown").strip().title() for f in self.findings)
        self.source_counts = sorted(raw_src.items(), key=lambda x: x[1], reverse=True)

        self.type_conf_data: dict = defaultdict(lambda: Counter())
        for f in self.findings:
            self.type_conf_data[(f.type or "unknown")][(f.confidence or "low").lower()] += 1

        raw_date = getattr(self.suspect, "scan_date", None) or getattr(
            self.suspect, "created_at", None
        )
        self.scan_date_str = raw_date.strftime("%Y-%m-%d %H:%M:%S") if raw_date else "Unknown"

    # ── Pre-render charts ─────────────────────────────────────────────────────
    def _prerender_charts(self):
        self._charts["gauge"] = _chart_gauge(self.threat_score)
        self._charts["donut"] = _chart_donut(
            self.high_conf_count, self.med_conf_count, self.low_conf_count
        )
        self._charts["source_bars"] = (
            _chart_source_bars(self.source_counts) if self.source_counts else None
        )

    # ── Narrative ─────────────────────────────────────────────────────────────
    def _generate_narrative(self) -> str:
        n = len(self.findings)
        dw = len(self.dark_web_findings)
        src = ", ".join(s for s, _ in self.source_counts[:3])
        itype = (self.suspect.input_type or "target").lower()
        parts = [
            f"Target <b>'{_esc(self.suspect.input_value)}'</b> ({itype}) has a confirmed "
            f"data presence across <b>{len(self.source_counts)} source(s)</b> yielding "
            f"<b>{n} total finding(s)</b> "
            f"(High: {self.high_conf_count}, Medium: {self.med_conf_count}, Low: {self.low_conf_count}). "
            f"Primary intelligence sources: {_esc(src)}.",
        ]
        if dw > 0:
            parts.append(
                f" <font color='#C0392B'><b>WARNING:</b></font> Dark web exposure detected "
                f"with {dw} finding(s) from underground sources."
            )
        else:
            parts.append(" No dark web or data breach exposure detected.")
        parts.append(
            f" Overall threat assessment: <b>{self.threat_score}/100 \u2014 {self.risk_label}</b>."
        )
        return "".join(parts)

    # ── Risk factor rows ──────────────────────────────────────────────────────
    def _compute_risk_factors(self) -> list:
        dw = len(self.dark_web_findings)
        breach_c = sum(1 for f in self.findings if "breach" in (f.type or "").lower())
        rows = []
        if dw > 0:
            rows.append(
                (
                    "Dark Web Exposure",
                    "DETECTED",
                    "#C0392B",
                    "#FFF0EE",
                    f"{dw} finding(s) from underground sources",
                )
            )
        else:
            rows.append(
                (
                    "Dark Web Exposure",
                    "CLEAR",
                    "#27AE60",
                    "#EEF8F2",
                    "No dark web presence detected",
                )
            )
        if breach_c > 0:
            rows.append(
                (
                    "Breach / Leak Exposure",
                    "FOUND",
                    "#E67E22",
                    "#FFF8EE",
                    f"{breach_c} breach-related finding(s)",
                )
            )
        else:
            rows.append(
                ("Breach / Leak Exposure", "NONE", "#27AE60", "#EEF8F2", "No breach data found")
            )
        rows.append(
            (
                "High-Confidence Findings",
                str(self.high_conf_count),
                "#1A6EA8",
                "#EEF4FB",
                f"{self.high_conf_count} verified finding(s) out of {len(self.findings)} total",
            )
        )
        rows.append(
            (
                "Source Breadth",
                str(len(self.source_counts)),
                "#3D6B4F",
                "#EFF5F1",
                ", ".join(s for s, _ in self.source_counts[:5]),
            )
        )
        return rows

    # ── Cover bullets ─────────────────────────────────────────────────────────
    def _cover_bullets(self) -> list:
        n = len(self.findings)
        dw = len(self.dark_web_findings)
        top = self.source_counts[0] if self.source_counts else ("N/A", 0)
        bullets = [
            f"{n} finding(s) across {len(self.source_counts)} source(s) "
            f"\u2014 top contributor: {_esc(top[0])} ({top[1]} findings)",
            f"Threat level <b>{self.threat_score}/100 \u2014 {self.risk_label}</b>"
            f" \u2014 {'<font color="#C0392B">dark web exposure detected</font>' if dw > 0 else 'no breach / dark web exposure'}",
        ]
        if self.high_conf_count > 0:
            bullets.append(
                f"<b>{self.high_conf_count}</b> high-confidence finding(s) verified across sources"
            )
        if dw > 0:
            bullets.append(
                f"<font color='#C0392B'><b>{dw}</b></font> dark web mention(s) — immediate review required"
            )
        top_type = max(
            self.type_conf_data, key=lambda t: sum(self.type_conf_data[t].values()), default=None
        )
        if top_type:
            bullets.append(
                f"Most common data type: <b>{_humanize_type(top_type)}</b> "
                f"({sum(self.type_conf_data[top_type].values())} occurrence(s))"
            )
        return bullets[:5]

    # ─────────────────────────────────────────────────────────────────────────
    # COVER PAGE  (includes embedded TOC — no separate TOC page)
    # ─────────────────────────────────────────────────────────────────────────
    def _build_cover(self) -> list:
        st = self.styles
        story = []

        # ── Banner ────────────────────────────────────────────────────────────
        banner = Table(
            [
                [
                    Paragraph(
                        "<b>OSINT PROFILER</b>",
                        ParagraphStyle(
                            "BL", fontName=_BBF, fontSize=15, textColor=C_WHITE, leading=19
                        ),
                    ),
                    Paragraph(
                        "CONFIDENTIAL INTELLIGENCE REPORT",
                        ParagraphStyle(
                            "BR",
                            fontName=_BF,
                            fontSize=8.5,
                            textColor=HexColor("#B8D4C0"),
                            alignment=TA_RIGHT,
                            leading=13,
                        ),
                    ),
                ]
            ],
            colWidths=[3.5 * inch, 3.5 * inch],
        )
        banner.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), C_DARK_SAGE),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 15),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 15),
                    ("LEFTPADDING", (0, 0), (0, 0), 18),
                    ("RIGHTPADDING", (1, 0), (1, 0), 16),
                    ("LINEBEFORE", (0, 0), (0, -1), 5, HexColor("#8FD4A8")),
                ]
            )
        )
        story.append(banner)
        story.append(Spacer(1, SP_SM))

        # ── Target info table (left) + Charts (right) ─────────────────────────
        itype = (self.suspect.input_type or "unknown").upper()
        info_data = [
            ["TARGET", _esc(self.suspect.input_value)],
            ["TYPE", itype],
            ["CASE ID", f"CASE-{self.suspect_id:04d}"],
            ["SCAN DATE", self.scan_date_str],
            ["GENERATED", self.gen_time],
        ]
        info_tbl = Table(info_data, colWidths=[1.3 * inch, 2.3 * inch])
        info_tbl.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (0, -1), _BBF),
                    ("FONTSIZE", (0, 0), (0, -1), 7.5),
                    ("TEXTCOLOR", (0, 0), (0, -1), C_DARK_SAGE),
                    ("BACKGROUND", (0, 0), (0, -1), C_LIGHT_BG),
                    ("FONTNAME", (1, 0), (1, -1), _BF),
                    ("FONTSIZE", (1, 0), (1, -1), 9),
                    ("TEXTCOLOR", (1, 0), (1, -1), C_DARK),
                    ("BACKGROUND", (1, 0), (1, -1), C_WHITE),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.4, C_RULE),
                ]
            )
        )

        gauge_img = self._img("gauge", 2.0 * inch, 1.36 * inch)
        donut_img = self._img("donut", 1.35 * inch, 1.3 * inch)

        if gauge_img or donut_img:
            # Left: info table | Right: gauge + donut side by side
            charts_row = Table(
                [[gauge_img or Spacer(1, 1), donut_img or Spacer(1, 1)]],
                colWidths=[2.0 * inch, 1.35 * inch],
            )
            charts_row.setStyle(
                TableStyle(
                    [
                        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 0),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                    ]
                )
            )
            top_layout = Table([[info_tbl, charts_row]], colWidths=[3.65 * inch, 3.35 * inch])
            top_layout.setStyle(
                TableStyle(
                    [
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 0),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                        ("BACKGROUND", (1, 0), (1, -1), C_CREAM),
                        ("BOX", (1, 0), (1, -1), 0.4, C_RULE),
                    ]
                )
            )
            story.append(top_layout)
        else:
            story.append(info_tbl)
        story.append(Spacer(1, SP_SM))

        # ── Threat score badge ─────────────────────────────────────────────────
        badge_clr = HexColor(_risk_color_hex(self.threat_score))
        badge_tbl = Table(
            [
                [
                    Paragraph(
                        f"THREAT SCORE: {self.threat_score}/100 \u2014 {self.risk_label}",
                        ParagraphStyle(
                            "Badge",
                            fontName=_BBF,
                            fontSize=13,
                            textColor=C_WHITE,
                            alignment=TA_CENTER,
                            leading=17,
                        ),
                    )
                ]
            ],
            colWidths=[7.0 * inch],
        )
        badge_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), badge_clr),
                    ("TOPPADDING", (0, 0), (-1, -1), 9),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
                    ("LINEBEFORE", (0, 0), (0, -1), 4, HexColor("#FFFFFF44")),
                ]
            )
        )
        story.append(badge_tbl)
        story.append(Spacer(1, SP_SM))

        # ── Metrics strip ─────────────────────────────────────────────────────
        n_findings = len(self.findings)
        n_sources = len(self.source_counts)
        n_dw = len(self.dark_web_findings)
        n_high = self.high_conf_count

        def _num(val, hex_clr):
            return Paragraph(
                str(val),
                ParagraphStyle(
                    f"N{hex_clr}",
                    fontName=_BBF,
                    fontSize=20,
                    leading=24,
                    alignment=TA_CENTER,
                    textColor=HexColor(hex_clr),
                ),
            )

        lbl_st = ParagraphStyle(
            "NLbl", fontName=_BF, fontSize=6.5, leading=9, alignment=TA_CENTER, textColor=C_MID
        )

        metrics_tbl = Table(
            [
                [
                    _num(n_findings, "#3D6B4F"),
                    _num(n_sources, "#1A6EA8"),
                    _num(n_dw, "#C0392B"),
                    _num(n_high, "#27AE60"),
                ],
                [
                    Paragraph("TOTAL FINDINGS", lbl_st),
                    Paragraph("SOURCES", lbl_st),
                    Paragraph("DARK WEB", lbl_st),
                    Paragraph("HIGH CONF", lbl_st),
                ],
            ],
            colWidths=[1.75 * inch] * 4,
        )
        metrics_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), C_CREAM),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LINEBELOW", (0, 0), (-1, 0), 0.5, C_RULE),
                    ("LINEBETWEEN", (0, 0), (-1, -1), 0.5, C_RULE),
                    ("TOPPADDING", (0, 0), (-1, 0), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                    ("TOPPADDING", (0, 1), (-1, 1), 0),
                    ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
                    ("BOX", (0, 0), (-1, -1), 0.5, C_RULE),
                ]
            )
        )
        story.append(metrics_tbl)
        story.append(Spacer(1, SP_SM))

        # ── Key Findings bullets ──────────────────────────────────────────────
        story.append(Paragraph("KEY FINDINGS", st["label"]))
        bst = ParagraphStyle(
            "CB",
            fontName=_BF,
            fontSize=8.5,
            textColor=C_DARK,
            leftIndent=10,
            spaceAfter=2,
            leading=13,
        )
        for b in self._cover_bullets():
            story.append(Paragraph(f"\u2022 {b}", bst))
        story.append(Spacer(1, SP_MD))

        # ── Embedded TOC ──────────────────────────────────────────────────────
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_RULE))
        story.append(Spacer(1, SP_XS))
        story.append(Paragraph("CONTENTS", st["label"]))
        story.append(Spacer(1, SP_XS))

        sec = 4
        toc_rows = [
            ["1", "Intelligence Summary"],
            ["2", "Data Landscape"],
            ["3", "Core Findings"],
        ]
        if self.dark_web_findings:
            toc_rows.append([str(sec), "Dark Web Intelligence"])
            sec += 1
        toc_rows.append([str(sec), "Appendix \u2014 Source Reference"])

        # 2-column compact TOC (2 entries per row)
        left_entries = toc_rows[:3]
        right_entries = toc_rows[3:]
        max_rows = max(len(left_entries), len(right_entries))

        def _toc_cell(num, title):
            return Table(
                [
                    [
                        Paragraph(num, st["toc_num"]),
                        Paragraph(title, st["toc_entry"]),
                    ]
                ],
                colWidths=[0.28 * inch, 3.0 * inch],
            )

        toc_grid = []
        for i in range(max_rows):
            left_cell = _toc_cell(*left_entries[i]) if i < len(left_entries) else Spacer(1, 1)
            right_cell = _toc_cell(*right_entries[i]) if i < len(right_entries) else Spacer(1, 1)
            toc_grid.append([left_cell, right_cell])

        toc_tbl = Table(toc_grid, colWidths=[3.5 * inch, 3.5 * inch])
        toc_tbl.setStyle(
            TableStyle(
                [
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        story.append(toc_tbl)
        story.append(Spacer(1, SP_SM))

        # ── Footer ────────────────────────────────────────────────────────────
        story.append(HRFlowable(width="100%", thickness=0.4, color=C_RULE))
        story.append(
            Paragraph(
                f"Generated: {self.gen_time} \u2502 OSINT Profiler v2.0 \u2502 CONFIDENTIAL",
                st["center"],
            )
        )

        story.append(PageBreak())
        return story

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 1: INTELLIGENCE SUMMARY
    # ─────────────────────────────────────────────────────────────────────────
    def _section_summary(self, sec_num: int) -> list:
        st = self.styles
        story = [Paragraph(f"{sec_num}. INTELLIGENCE SUMMARY", st["h1"]), Spacer(1, SP_SM)]

        # Profile table + gauge side by side
        top_src = (
            f"{self.source_counts[0][0]} ({self.source_counts[0][1]})"
            if self.source_counts
            else "N/A"
        )
        profile_data = [
            ["Case ID", f"CASE-{self.suspect_id:04d}"],
            ["Target", _esc(self.suspect.input_value)],
            ["Input Type", (self.suspect.input_type or "unknown").upper()],
            ["Scan Date", self.scan_date_str],
            ["Threat Score", f"{self.threat_score}/100 \u2014 {self.risk_label}"],
            ["Top Source", _esc(top_src)],
            ["Total Findings", str(len(self.findings))],
            ["High Confidence", str(self.high_conf_count)],
            ["Dark Web Hits", str(len(self.dark_web_findings))],
        ]
        profile_tbl = Table(profile_data, colWidths=[1.5 * inch, 2.3 * inch])
        profile_tbl.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (0, -1), _BBF),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("TEXTCOLOR", (0, 0), (0, -1), C_DARK_SAGE),
                    ("BACKGROUND", (0, 0), (0, -1), C_LIGHT_BG),
                    ("BACKGROUND", (1, 0), (1, -1), C_WHITE),
                    ("FONTNAME", (1, 0), (1, -1), _BF),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.3, C_RULE),
                ]
            )
        )

        gauge_img = self._img("gauge", 3.15 * inch, 2.2 * inch)
        if gauge_img:
            side = Table([[profile_tbl, gauge_img]], colWidths=[3.85 * inch, 3.15 * inch])
            side.setStyle(
                TableStyle(
                    [
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 0),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                        ("BACKGROUND", (1, 0), (1, -1), C_CREAM),
                        ("ALIGN", (1, 0), (1, -1), "CENTER"),
                    ]
                )
            )
            story.append(side)
        else:
            story.append(profile_tbl)
        story.append(Spacer(1, SP_MD))

        # Assessment callout box
        story.append(Paragraph("Assessment", st["h2"]))
        story.append(Spacer(1, SP_XS))
        story.append(
            _callout_box(
                [
                    Paragraph(
                        self._generate_narrative(),
                        ParagraphStyle(
                            "Narr", fontName=_BF, fontSize=9, textColor=C_DARK, leading=14
                        ),
                    ),
                ]
            )
        )
        story.append(Spacer(1, SP_MD))

        # Risk factor table — status cells get colored background
        risk_rows = self._compute_risk_factors()
        if risk_rows:
            story.append(Paragraph("Risk Factor Overview", st["h2"]))
            story.append(Spacer(1, SP_XS))
            tbl_data = [["Risk Factor", "Status", "Details"]]
            for factor, status, clr, bg, detail in risk_rows:
                status_para = Paragraph(
                    f'<font color="{clr}"><b>{status}</b></font>',
                    ParagraphStyle(
                        "St", fontName=_BBF, fontSize=8.5, alignment=TA_CENTER, leading=11
                    ),
                )
                tbl_data.append([factor, status_para, detail])

            t = Table(tbl_data, colWidths=[2.1 * inch, 1.1 * inch, 3.8 * inch], repeatRows=1)
            cmds = [
                ("BACKGROUND", (0, 0), (-1, 0), C_DARK_SAGE),
                ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                ("FONTNAME", (0, 0), (-1, 0), _BBF),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("FONTNAME", (0, 1), (-1, -1), _BF),
                ("FONTSIZE", (0, 1), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, C_RULE),
            ]
            for i, (_, _, clr, bg, _) in enumerate(risk_rows, start=1):
                cmds.append(("BACKGROUND", (0, i), (-1, i), HexColor(bg)))
                cmds.append(("BACKGROUND", (1, i), (1, i), HexColor(bg)))
            t.setStyle(TableStyle(cmds))
            story.append(t)

        story.append(PageBreak())
        return story

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 2: DATA LANDSCAPE
    # ─────────────────────────────────────────────────────────────────────────
    def _section_data_landscape(self, sec_num: int) -> list:
        st = self.styles
        story = [Paragraph(f"{sec_num}. DATA LANDSCAPE", st["h1"]), Spacer(1, SP_SM)]

        # Source bar chart
        n_src = min(14, len(self.source_counts))
        bar_h = max(2.4, min(5.2, n_src * 0.38))
        src_img = self._img("source_bars", 7.0 * inch, bar_h * inch)
        if src_img:
            story.append(
                KeepTogether(
                    [
                        Paragraph("Intelligence Sources", st["h2"]),
                        Spacer(1, SP_XS),
                        src_img,
                    ]
                )
            )
        else:
            story.append(
                Paragraph(
                    f"Intelligence collected from {len(self.source_counts)} source(s).", st["body"]
                )
            )
        story.append(Spacer(1, SP_MD))

        # Finding type breakdown
        if self.type_conf_data:
            top_types = sorted(
                self.type_conf_data,
                key=lambda t: sum(self.type_conf_data[t].values()),
                reverse=True,
            )[:12]
            type_rows = [["Finding Type", "Total", "High", "Medium", "Low"]]
            for ftype in top_types:
                c = self.type_conf_data[ftype]
                h, m, lo = c.get("high", 0), c.get("medium", 0), c.get("low", 0)
                type_rows.append([_humanize_type(ftype), str(h + m + lo), str(h), str(m), str(lo)])
            story.append(
                KeepTogether(
                    [
                        Paragraph("Finding Type Breakdown", st["h2"]),
                        Spacer(1, SP_XS),
                        _std_table(
                            type_rows,
                            [3.2 * inch, 0.85 * inch, 0.85 * inch, 1.05 * inch, 1.05 * inch],
                        ),
                    ]
                )
            )

        # No Spacer+HR before PageBreak — this was causing the blank page
        story.append(PageBreak())
        return story

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 3: CORE FINDINGS
    # ─────────────────────────────────────────────────────────────────────────
    def _section_findings(self, sec_num: int) -> list:
        st = self.styles
        story = [Paragraph(f"{sec_num}. CORE FINDINGS", st["h1"]), Spacer(1, SP_SM)]

        # Extracted identifiers
        emails = list(getattr(self.entities, "emails", None) or [])[:15]
        usernames = list(getattr(self.entities, "usernames", None) or [])[:15]
        ips = list(getattr(self.entities, "ips", None) or [])[:10]
        domains = list(getattr(self.entities, "domains", None) or [])[:10]
        phones = list(getattr(self.entities, "phones", None) or [])[:10]
        onions = list(getattr(self.entities, "onion_addresses", None) or [])[:10]

        entity_rows = []
        for label, items in [
            ("Emails", emails),
            ("Usernames", usernames),
            ("IP Addresses", ips),
            ("Domains", domains),
            ("Phone Numbers", phones),
            ("Onion Addresses", onions),
        ]:
            if items:
                vals = ", ".join(_esc(str(x)) for x in items[:6])
                if len(items) > 6:
                    vals += f" \u2026 (+{len(items) - 6} more)"
                entity_rows.append([label, str(len(items)), vals])

        if entity_rows:
            story.append(
                KeepTogether(
                    [
                        Paragraph("Extracted Identifiers", st["h2"]),
                        Spacer(1, SP_XS),
                        _std_table(
                            [["Entity Type", "Count", "Extracted Values"]] + entity_rows,
                            [1.8 * inch, 0.6 * inch, 4.6 * inch],
                        ),
                    ]
                )
            )
        else:
            story.append(
                KeepTogether(
                    [
                        Paragraph("Extracted Identifiers", st["h2"]),
                        Paragraph(
                            "No structured entities automatically extracted from the collected findings.",
                            st["body"],
                        ),
                    ]
                )
            )
        story.append(Spacer(1, SP_MD))

        # Split sources: "large" get full subsections, "small" get one compact table
        by_source: dict = defaultdict(list)
        for f in self.findings:
            by_source[(f.source_name or "Unknown").strip().title()].append(f)

        THRESHOLD = 3  # sources with < threshold findings → compact table
        _PLATFORM_TYPES = ("username_presence", "site_registration")
        large_sources = [(n, c) for n, c in self.source_counts if c >= THRESHOLD][:5]
        small_sources = [(n, c) for n, c in self.source_counts if c < THRESHOLD]

        story.append(Paragraph("Key Findings by Source", st["h2"]))
        story.append(Spacer(1, SP_XS))

        # ── Full subsections for large sources ────────────────────────────────
        for src_name, src_count in large_sources:
            src_findings = by_source.get(src_name, [])
            if not src_findings:
                continue

            story.append(
                KeepTogether(
                    [
                        _src_header(src_name, src_count),
                        Spacer(1, SP_XS),
                    ]
                )
            )

            up_finds = [f for f in src_findings if (f.type or "") in _PLATFORM_TYPES]
            oth_finds = [f for f in src_findings if (f.type or "") not in _PLATFORM_TYPES]
            is_sher = "sherlock" in src_name.lower()

            if is_sher or len(up_finds) >= 8:
                platforms = []
                for f in up_finds:
                    raw = str(f.value or "").strip()
                    if raw.startswith("http"):
                        try:
                            host = urlparse(raw).netloc.lstrip("www.")
                            raw = host.split(".")[0].title() if host else raw
                        except Exception:
                            pass
                    raw = raw[:28]
                    if raw:
                        platforms.append(raw)

                if platforms:
                    story.append(
                        Paragraph(
                            f"Username confirmed on <b>{len(platforms)}</b> platform(s):",
                            st["body"],
                        )
                    )
                    story.append(Spacer(1, SP_XS))
                    shown = platforms[:50]
                    grid_data = []
                    for i in range(0, len(shown), 5):
                        chunk = shown[i : i + 5]
                        while len(chunk) < 5:
                            chunk.append("")
                        grid_data.append(chunk)
                    grid = Table(grid_data, colWidths=[1.4 * inch] * 5)
                    g_cmds = [
                        ("FONTNAME", (0, 0), (-1, -1), _BF),
                        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                        ("GRID", (0, 0), (-1, -1), 0.3, C_RULE),
                    ]
                    for i in range(len(grid_data)):
                        bg = C_LIGHT_BG if i % 2 == 0 else C_WHITE
                        g_cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
                    grid.setStyle(TableStyle(g_cmds))
                    story.append(grid)
                    if len(platforms) > 50:
                        story.append(
                            Paragraph(
                                f"\u2026 {len(platforms) - 50} more platform(s) in the Appendix.",
                                st["small"],
                            )
                        )
                    story.append(Spacer(1, SP_SM))
                src_findings = oth_finds
                if not src_findings:
                    story.append(Spacer(1, SP_SM))
                    continue

            # Standard findings table
            tdata = [["Type", "Details", "Time", "Conf."]]
            for f in src_findings[:15]:
                val = str(f.value or "")
                disp = val[:120] + ("\u2026" if len(val) > 120 else "")
                conf = (f.confidence or "low").lower()
                conf_hex = {"high": "#27AE60", "medium": "#E67E22", "low": "#888888"}.get(
                    conf, "#888888"
                )
                # Build enriched detail cell: value + extra_json + source_url
                detail_parts = [_esc(disp)]
                ej_snip = _extra_json_snippet(f.extra_json)
                if ej_snip:
                    detail_parts.append(
                        f'<br/><font size="6.5" color="#777777">{_esc(ej_snip)}</font>'
                    )
                if f.source_url:
                    url_disp = str(f.source_url)[:70]
                    detail_parts.append(
                        f'<br/><font size="6" color="#5A2D82">{_esc(url_disp)}</font>'
                    )
                detail_text = "".join(detail_parts)
                ts = f.captured_at.strftime("%H:%M:%S") if f.captured_at else ""
                tdata.append(
                    [
                        _esc(_humanize_type(f.type or "")[:26]),
                        Paragraph(detail_text, st["finding_val"]),
                        _esc(ts),
                        Paragraph(
                            f'<font color="{conf_hex}"><b>{_esc(conf.upper())}</b></font>',
                            st["conf_badge"],
                        ),
                    ]
                )

            if len(tdata) > 1:
                t = Table(
                    tdata, colWidths=[1.3 * inch, 3.9 * inch, 0.8 * inch, 1.0 * inch], repeatRows=1
                )
                t_cmds = [
                    ("BACKGROUND", (0, 0), (-1, 0), C_DARK_SAGE),
                    ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                    ("FONTNAME", (0, 0), (-1, 0), _BBF),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("FONTNAME", (0, 1), (-1, -1), _BF),
                    ("FONTSIZE", (0, 1), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.4, C_RULE),
                ]
                conf_bg = {"high": HexColor("#E8F8EF"), "medium": HexColor("#FEF9E7")}
                for row_i, f in enumerate(src_findings[:15], start=1):
                    bg = conf_bg.get((f.confidence or "low").lower(), C_WHITE)
                    t_cmds.append(("BACKGROUND", (0, row_i), (-1, row_i), bg))
                t.setStyle(TableStyle(t_cmds))
                story.append(t)

            if len(src_findings) > 15:
                story.append(
                    Paragraph(
                        f"\u2026 {len(src_findings) - 15} additional finding(s) from this source in Appendix.",
                        st["small"],
                    )
                )
            story.append(Spacer(1, SP_MD))

        # ── Compact table for small sources ───────────────────────────────────
        if small_sources:
            rows = [["Platform", "Category", "Type", "Key Detail", "Conf."]]
            for src_name, src_count in small_sources:
                src_finds = by_source.get(src_name, [])
                for f in src_finds[:1]:
                    val = str(f.value or "")
                    disp = val[:60] + ("\u2026" if len(val) > 60 else "")
                    conf = (f.confidence or "low").lower()
                    conf_hex = {"high": "#27AE60", "medium": "#E67E22", "low": "#888888"}.get(
                        conf, "#888888"
                    )
                    # Enriched detail cell
                    detail_parts = [_esc(disp)]
                    ej_snip = _extra_json_snippet(f.extra_json, max_pairs=2)
                    if ej_snip:
                        detail_parts.append(
                            f'<br/><font size="6.5" color="#777777">{_esc(ej_snip)}</font>'
                        )
                    rows.append(
                        [
                            _esc(src_name),
                            _cat_label(src_name),
                            _esc(_humanize_type(f.type or "")[:20]),
                            Paragraph("".join(detail_parts), st["finding_val"]),
                            Paragraph(
                                f'<font color="{conf_hex}"><b>{conf.upper()}</b></font>',
                                st["conf_badge"],
                            ),
                        ]
                    )

            if len(rows) > 1:
                t = Table(
                    rows,
                    colWidths=[1.2 * inch, 0.8 * inch, 1.2 * inch, 3.2 * inch, 0.6 * inch],
                    repeatRows=1,
                )
                cmds = [
                    ("BACKGROUND", (0, 0), (-1, 0), C_DARK_SAGE),
                    ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                    ("FONTNAME", (0, 0), (-1, 0), _BBF),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("FONTNAME", (0, 1), (-1, -1), _BF),
                    ("FONTSIZE", (0, 1), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.4, C_RULE),
                ]
                for i in range(1, len(rows)):
                    bg = C_LIGHT_BG if i % 2 == 0 else C_WHITE
                    cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
                t.setStyle(TableStyle(cmds))
                story.append(
                    KeepTogether(
                        [
                            Paragraph("Additional Platform Accounts", st["h2"]),
                            Spacer(1, SP_XS),
                            t,
                        ]
                    )
                )
            story.append(Spacer(1, SP_SM))

        story.append(Spacer(1, SP_LG))
        return story

    # ─────────────────────────────────────────────────────────────────────────
    # SECTION 4 (conditional): DARK WEB INTELLIGENCE
    # ─────────────────────────────────────────────────────────────────────────
    def _section_dark_web(self, sec_num: int) -> list:
        if not self.dark_web_findings:
            return []

        st = self.styles
        story = [Paragraph(f"{sec_num}. DARK WEB INTELLIGENCE", st["dw_h1"]), Spacer(1, SP_SM)]

        story.append(
            _callout_box(
                [
                    Paragraph(
                        f'<font color="#7A0000"><b>WARNING:</b></font> '
                        f"{len(self.dark_web_findings)} dark web finding(s) detected. "
                        "Review immediately and verify identity exposure.",
                        ParagraphStyle(
                            "DWN", fontName=_BF, fontSize=9, textColor=C_DARK, leading=14
                        ),
                    )
                ],
                accent_color=C_DARK_WEB,
            )
        )
        story.append(Spacer(1, SP_SM))

        by_source: dict = defaultdict(list)
        for f in self.dark_web_findings:
            by_source[(f.source_name or "Unknown").strip().title()].append(f)

        for src_key in sorted(by_source, key=lambda k: len(by_source[k]), reverse=True):
            src_findings = by_source[src_key]
            story.append(
                Paragraph(f"{_esc(src_key)} ({len(src_findings)} mention(s))", st["dw_h2"])
            )

            tdata = [["Type", "Information", "Time", "Confidence"]]
            for f in src_findings[:20]:
                val = str(f.value or "")
                onion = extract_onion_address(val)
                disp = f"[ONION] {onion[:38]} | {val[:68]}" if onion else val[:108]
                conf = (f.confidence or "low").lower()
                # Enriched detail cell
                detail_parts = [_esc(disp)]
                ej_snip = _extra_json_snippet(f.extra_json, max_pairs=2)
                if ej_snip:
                    detail_parts.append(
                        f'<br/><font size="6.5" color="#AAAAAA">{_esc(ej_snip)}</font>'
                    )
                ts = f.captured_at.strftime("%H:%M:%S") if f.captured_at else ""
                tdata.append(
                    [
                        _esc(_humanize_type(f.type or "")),
                        Paragraph("".join(detail_parts), st["finding_val"]),
                        _esc(ts),
                        _esc(conf.upper()),
                    ]
                )

            t = Table(
                tdata, colWidths=[1.3 * inch, 3.7 * inch, 0.8 * inch, 1.2 * inch], repeatRows=1
            )
            t_cmds = [
                ("BACKGROUND", (0, 0), (-1, 0), C_DARK_WEB),
                ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                ("FONTNAME", (0, 0), (-1, 0), _BBF),
                ("FONTNAME", (0, 1), (-1, -1), _BF),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, C_DARK_WEB),
            ]
            for i in range(1, len(tdata)):
                bg = HexColor("#FFF2F2") if i % 2 == 0 else C_WHITE
                t_cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
            t.setStyle(TableStyle(t_cmds))
            story.append(t)
            story.append(Spacer(1, SP_MD))

        onions = [extract_onion_address(str(f.value or "")) for f in self.dark_web_findings]
        onions = [o for o in onions if o]
        if onions:
            story.append(Paragraph("Onion Addresses Detected", st["dw_h2"]))
            for o in onions[:15]:
                story.append(Paragraph(_esc(o), st["mono"]))

        story.append(PageBreak())
        return story

    # ─────────────────────────────────────────────────────────────────────────
    # APPENDIX
    # ─────────────────────────────────────────────────────────────────────────
    def _section_appendix(self, sec_num: int) -> list:
        st = self.styles
        story = [
            Paragraph(f"{sec_num}. APPENDIX \u2014 SOURCE REFERENCE", st["h1"]),
            Spacer(1, SP_SM),
        ]

        # Source summary table
        by_source: dict = defaultdict(list)
        for f in self.findings:
            by_source[(f.source_name or "Unknown").strip().title()].append(f)

        src_rows = [["Source", "Category", "Total", "High", "Med", "Low"]]
        for src_name, _ in self.source_counts:
            fs = by_source.get(src_name, [])
            cc = Counter((f.confidence or "low").lower() for f in fs)
            src_rows.append(
                [
                    _esc(src_name),
                    _cat_label(src_name),
                    str(len(fs)),
                    str(cc.get("high", 0)),
                    str(cc.get("medium", 0)),
                    str(cc.get("low", 0)),
                ]
            )
        story.append(Paragraph("Source Summary", st["h2"]))
        story.append(Spacer(1, SP_XS))
        story.append(
            _std_table(
                src_rows, [2.5 * inch, 1.3 * inch, 0.7 * inch, 0.7 * inch, 0.7 * inch, 1.1 * inch]
            )
        )
        story.append(Spacer(1, SP_MD))

        # ── Overflow findings (promised "in Appendix" from Core Findings) ─────
        _PLATFORM_TYPES = ("username_presence", "site_registration")
        THRESHOLD = 3
        large_sources = [(n, c) for n, c in self.source_counts if c >= THRESHOLD][:5]

        overflow_added = False
        for src_name, src_count in large_sources:
            src_findings = by_source.get(src_name, [])
            if not src_findings:
                continue

            is_sher = "sherlock" in src_name.lower()
            up_finds = [f for f in src_findings if (f.type or "") in _PLATFORM_TYPES]
            oth_finds = [f for f in src_findings if (f.type or "") not in _PLATFORM_TYPES]

            # For Sherlock: emit the remaining platform names (51+)
            if is_sher or len(up_finds) >= 8:
                platforms = []
                for f in up_finds:
                    raw = str(f.value or "").strip()
                    if raw.startswith("http"):
                        try:
                            host = urlparse(raw).netloc.lstrip("www.")
                            raw = host.split(".")[0].title() if host else raw
                        except Exception:
                            pass
                    raw = raw[:28]
                    if raw:
                        platforms.append(raw)
                remaining_plat = platforms[50:]
                if remaining_plat:
                    if not overflow_added:
                        story.append(Paragraph("Complete Finding Details", st["h2"]))
                        story.append(Spacer(1, SP_XS))
                        overflow_added = True
                    story.append(
                        KeepTogether(
                            [
                                _src_header(src_name, len(platforms)),
                                Spacer(1, SP_XS),
                                Paragraph(
                                    f"Additional platform(s) confirmed ({len(remaining_plat)} more, platforms 51\u2013{len(platforms)}):",
                                    st["body"],
                                ),
                                Spacer(1, SP_XS),
                            ]
                        )
                    )
                    grid_data = []
                    for i in range(0, len(remaining_plat), 5):
                        chunk = remaining_plat[i : i + 5]
                        while len(chunk) < 5:
                            chunk.append("")
                        grid_data.append(chunk)
                    grid = Table(grid_data, colWidths=[1.4 * inch] * 5)
                    g_cmds = [
                        ("FONTNAME", (0, 0), (-1, -1), _BF),
                        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                        ("GRID", (0, 0), (-1, -1), 0.3, C_RULE),
                    ]
                    for i in range(len(grid_data)):
                        bg = C_LIGHT_BG if i % 2 == 0 else C_WHITE
                        g_cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
                    grid.setStyle(TableStyle(g_cmds))
                    story.append(grid)
                    story.append(Spacer(1, SP_MD))
                # Use oth_finds for the table overflow below
                src_findings = oth_finds

            # For all large sources: emit findings 16+ in full table
            overflow = src_findings[15:]
            if not overflow:
                continue

            if not overflow_added:
                story.append(Paragraph("Complete Finding Details", st["h2"]))
                story.append(Spacer(1, SP_XS))
                overflow_added = True

            story.append(
                KeepTogether(
                    [
                        _src_header(src_name, src_count),
                        Spacer(1, SP_XS),
                        Paragraph(
                            f"Continued — findings 16\u2013{len(src_findings)} of {src_count}:",
                            st["body"],
                        ),
                        Spacer(1, SP_XS),
                    ]
                )
            )

            tdata = [["Type", "Details", "Time", "Conf."]]
            for f in overflow:
                val = str(f.value or "")
                disp = val[:120] + ("\u2026" if len(val) > 120 else "")
                conf = (f.confidence or "low").lower()
                conf_hex = {"high": "#27AE60", "medium": "#E67E22", "low": "#888888"}.get(
                    conf, "#888888"
                )
                detail_parts = [_esc(disp)]
                ej_snip = _extra_json_snippet(f.extra_json)
                if ej_snip:
                    detail_parts.append(
                        f'<br/><font size="6.5" color="#777777">{_esc(ej_snip)}</font>'
                    )
                if f.source_url:
                    url_disp = str(f.source_url)[:70]
                    detail_parts.append(
                        f'<br/><font size="6" color="#5A2D82">{_esc(url_disp)}</font>'
                    )
                ts = f.captured_at.strftime("%H:%M:%S") if f.captured_at else ""
                tdata.append(
                    [
                        _esc(_humanize_type(f.type or "")[:26]),
                        Paragraph("".join(detail_parts), st["finding_val"]),
                        _esc(ts),
                        Paragraph(
                            f'<font color="{conf_hex}"><b>{_esc(conf.upper())}</b></font>',
                            st["conf_badge"],
                        ),
                    ]
                )
            t = Table(
                tdata, colWidths=[1.3 * inch, 3.9 * inch, 0.8 * inch, 1.0 * inch], repeatRows=1
            )
            t_cmds = [
                ("BACKGROUND", (0, 0), (-1, 0), C_DARK_SAGE),
                ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                ("FONTNAME", (0, 0), (-1, 0), _BBF),
                ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                ("FONTNAME", (0, 1), (-1, -1), _BF),
                ("FONTSIZE", (0, 1), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, C_RULE),
            ]
            conf_bg = {"high": HexColor("#E8F8EF"), "medium": HexColor("#FEF9E7")}
            for row_i, f in enumerate(overflow, start=1):
                bg = conf_bg.get((f.confidence or "low").lower(), C_WHITE)
                t_cmds.append(("BACKGROUND", (0, row_i), (-1, row_i), bg))
            t.setStyle(TableStyle(t_cmds))
            story.append(t)
            story.append(Spacer(1, SP_MD))

        # Confidence distribution callout
        story.append(
            _callout_box(
                [
                    Paragraph(
                        f"Confidence Distribution \u2014 "
                        f'<font color="#27AE60"><b>High: {self.high_conf_count}</b></font> | '
                        f'<font color="#E67E22"><b>Medium: {self.med_conf_count}</b></font> | '
                        f"<b>Low: {self.low_conf_count}</b> | "
                        f"Total: {len(self.findings)} finding(s)",
                        ParagraphStyle(
                            "CD", fontName=_BF, fontSize=9, textColor=C_DARK, leading=13
                        ),
                    ),
                ]
            )
        )
        story.append(Spacer(1, SP_MD))

        # Scan metadata — 4-column compact layout, Sources Scanned spans full row
        _src_str = ", ".join(s for s, _ in self.source_counts)
        meta_rows = [
            ["Report Generated", self.gen_time, "Scan Date", self.scan_date_str],
            ["Case ID", f"CASE-{self.suspect_id:04d}", "Target", _esc(self.suspect.input_value)],
            [
                "Input Type",
                (self.suspect.input_type or "unknown").upper(),
                "Total Findings",
                str(len(self.findings)),
            ],
            [
                "Dark Web Hits",
                str(len(self.dark_web_findings)),
                "Report Tool",
                "OSINT Profiler v2.0",
            ],
            ["Sources Scanned", _src_str, "", ""],
        ]
        _cw = [1.55 * inch, 2.0 * inch, 1.55 * inch, 1.9 * inch]
        meta_tbl = Table(meta_rows, colWidths=_cw)
        meta_tbl.setStyle(
            TableStyle(
                [
                    ("FONTNAME", (0, 0), (-1, -1), _BF),
                    ("FONTNAME", (0, 0), (0, -1), _BBF),
                    ("FONTNAME", (2, 0), (2, -1), _BBF),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BACKGROUND", (0, 0), (0, -1), C_LIGHT_BG),
                    ("BACKGROUND", (2, 0), (2, -1), C_LIGHT_BG),
                    ("BACKGROUND", (1, 0), (1, -1), C_WHITE),
                    ("BACKGROUND", (3, 0), (3, -1), C_WHITE),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.3, C_RULE),
                    ("LINEBEFORE", (2, 0), (2, -2), 0.3, C_RULE),
                    # Sources Scanned row: value spans cols 1–3
                    ("SPAN", (1, 4), (3, 4)),
                    ("BACKGROUND", (1, 4), (3, 4), C_WHITE),
                ]
            )
        )
        story.append(
            KeepTogether(
                [
                    Paragraph("Scan Metadata", st["h2"]),
                    Spacer(1, SP_XS),
                    meta_tbl,
                ]
            )
        )
        return story


# ─────────────────────────────────────────────────────────────────────────────
# Public Entry Point
# ─────────────────────────────────────────────────────────────────────────────
def generate_pdf_report(suspect_id: int, output_path: str = None) -> str:
    """Generate a full PDF intelligence report. Returns the output file path."""
    _register_fonts()
    _REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if not output_path:
        db = SessionLocal()
        try:
            suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
            raw_val = suspect.input_value if suspect else str(suspect_id)
        finally:
            db.close()
        safe_val = _safe_filename(raw_val)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = str(_REPORTS_DIR / f"OSINT_Report_{safe_val}_{timestamp}.pdf")

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    return PDFReportBuilder(suspect_id, output_path).build()
