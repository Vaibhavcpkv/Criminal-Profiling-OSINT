"""
Styled finding card widget for the cyber-vibe results panel.
"""

import json
from urllib.parse import unquote

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)


def _lighter(hex_color: str, factor: float = 0.35) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = min(255, int(r + (255 - r) * factor))
    g = min(255, int(g + (255 - g) * factor))
    b = min(255, int(b + (255 - b) * factor))
    return f"#{r:02X}{g:02X}{b:02X}"


def _darker(hex_color: str, factor: float = 0.30) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = max(0, int(r * (1 - factor)))
    g = max(0, int(g * (1 - factor)))
    b = max(0, int(b * (1 - factor)))
    return f"#{r:02X}{g:02X}{b:02X}"


def _card_shadow(widget, blur: int = 32, offset: int = 8, alpha: int = 145):
    shadow = QGraphicsDropShadowEffect(widget)
    shadow.setBlurRadius(blur)
    shadow.setOffset(offset, offset)
    shadow.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(shadow)


_SOURCE_COLORS = {
    "Twitter": "#809EB1",
    "Reddit": "#C58C5A",
    "GitHub": "#BFAEDF",
    "Sherlock": "#97A396",
    "Instagram": "#E0A091",
    "Snapchat": "#C9B96E",
    "Telegram": "#80B9DB",
    "Discord": "#A88EDF",
    "Twitch": "#CB9EE5",
    "LinkedIn": "#6B9DC8",
    "Pinterest": "#C18991",
    "HIBP": "#E0AC73",
    "Dark Web": "#A57E5A",
    "Ahmia.fi": "#A57E5A",
    "Ahmia.fi (Tor)": "#A57E5A",
    "Shodan": "#C58C5A",
    "ipinfo.io": "#80B9DB",
    "DNS": "#A8BAC7",
    "WHOIS": "#97A396",
    "Normalization": "#A8BAC7",
    "crt.sh": "#97A396",
    "Phone Profiler": "#98C7A2",
    "Phone Intelligence": "#80B9DB",
    "Number Format": "#A8BAC7",
    "Carrier Lookup": "#80B9DB",
    "Number Type": "#80B9DB",
    "Geolocation": "#80B9DB",
    "Timezone Lookup": "#A8BAC7",
    "Breach Aggregator": "#E0AC73",
    "Pastebin Scanner": "#8ACFC4",
    "Email Profiler": "#80A1DB",
    "Reputation Analysis": "#BFAEDF",
    "WhatsApp": "#25D366",
    "Truecaller": "#1A73E8",
    "AbuseIPDB": "#E07A5F",
    # Image Recon sources
    "EXIF": "#4A90A4",
    "Image Hash": "#4A90A4",
    "Yandex Images": "#FFCC00",
    "Google Lens": "#4285F4",
    "Google Vision": "#34A853",
    "TinEye": "#FF6B35",
    "Face Analysis": "#BFAEDF",
    "ELA": "#C58C5A",
    "OCR": "#5B8DB8",
    "AI Detection": "#9B59B6",
    "Steganography": "#2ECC71",
    "Face Match": "#E91E8C",
    # Extended key-free OSINT sources
    "Keybase": "#33A0FF",
    "GitLab": "#FC6D26",
    "Hacker News": "#FF6600",
    "Dev.to": "#9CA3AF",
    "Bluesky": "#1185FE",
    "Mastodon": "#6364FF",
    "npm": "#CB3837",
    "Docker Hub": "#2496ED",
    "PyPI": "#3775A9",
    "Gravatar": "#1E8CBE",
    "Disposable Check": "#E0AC73",
    "Email Security": "#8ACFC4",
    "Shodan InternetDB": "#C58C5A",
    "GreyNoise": "#A8BAC7",
    "RDAP": "#97A396",
    "ip-api": "#80B9DB",
    "HackerTarget": "#98C7A2",
    "Web Security": "#809EB1",
    "Identity Correlation": "#BFAEDF",
}
_DEFAULT_COLOR = "#97A396"

_CONF_COLORS = {
    "high": "#97A396",
    "medium": "#E0AC73",
    "low": "#A8BAC7",
}

_FRIENDLY_LABELS = {
    # Phone findings
    "phone_country": "Country Code",
    "phone_local": "Local Number",
    "phone_international": "International Format",
    "phone_e164": "E.164 Format",
    "phone_carrier": "Carrier / Provider",
    "phone_type": "Line Type",
    "phone_region": "Region / Location",
    "phone_country_code": "Country",
    "phone_timezone": "Timezone",
    "phone_summary": "Phone Intelligence Summary",
    "phone_validity": "Number Validity",
    "phone_report": "Phone OSINT Report",
    "phone_social_hint": "Social Media Link",
    "phone_web_mention": "Web Mention",
    "phone_fraud_score": "Fraud Score",
    "phone_voip": "VoIP Detection",
    "phone_prepaid": "Prepaid Status",
    "phone_active": "Active Status",
    "phone_owner": "Owner Name",
    "phone_leaked": "Data Leak Alert",
    "phone_hlr": "HLR Lookup",
    # IP findings
    "ip_hostname": "Hostname",
    "ip_city": "City",
    "ip_region": "Region",
    "ip_country": "Country",
    "ip_org": "Organization / ISP",
    "ip_timezone": "Timezone",
    "ip_vpn_flag": "VPN Detected",
    "ip_tor_flag": "Tor Exit Node",
    "ip_abuse_score": "Abuse Confidence Score",
    "ip_total_reports": "Total Abuse Reports",
    "ip_last_reported": "Last Reported",
    "open_port": "Open Port",
    "vulnerability": "Vulnerability (CVE)",
    "resolved_ip": "Resolved IP Address",
    "email_web_mention": "Web Mention",
    "ip_web_mention": "Web Mention",
    "domain_web_mention": "Web Mention",
    "username_web_mention": "Web Mention",
    # Username findings
    "username_presence": "Profile Found",
    "sherlock_summary": "Sherlock Scan Summary",
    "linkedin_profile": "LinkedIn Profile",
    "instagram_profile": "Instagram Profile",
    "instagram_post": "Instagram Post",
    "snapchat_profile": "Snapchat Profile",
    "telegram_profile": "Telegram Profile",
    "discord_profile": "Discord Account",
    "twitch_profile": "Twitch Channel",
    "pinterest_profile": "Pinterest Profile",
    "github_activity": "GitHub Activity",
    "reddit_comment": "Reddit Comment",
    "reddit_profile": "Reddit Profile",
    "twitter_profile": "Twitter / X Profile",
    "domain_whois": "WHOIS Record",
    "domain_dns": "DNS Record",
    "dns_record": "DNS Record",
    "ssl_cert": "SSL Certificate",
    "subdomain": "Subdomain",
    "email_profile": "Email Profile",
    "email_validation": "Email Validation",
    "email_breach": "Email Breach",
    "email_account": "Registered Account",
    # Twitter
    "twitter_display_name": "Display Name",
    "twitter_bio": "Bio",
    "twitter_location": "Location",
    "twitter_joined": "Joined",
    "twitter_followers": "Followers",
    "twitter_tweet": "Tweet",
    # Reddit
    "reddit_karma": "Total Karma",
    "reddit_account_created": "Account Created",
    "reddit_post": "Post",
    # GitHub
    "github_name": "Name",
    "github_bio": "Bio",
    "github_location": "Location",
    "github_public_repos": "Public Repos",
    # Extended key-free OSINT & Identity Correlation
    "keybase_profile": "Keybase Profile",
    "keybase_verified_proof": "Keybase Signed Proof",
    "gitlab_profile": "GitLab Profile",
    "hackernews_profile": "Hacker News Profile",
    "devto_profile": "Dev.to Profile",
    "bluesky_profile": "Bluesky Profile",
    "mastodon_profile": "Mastodon Profile",
    "npm_maintainer": "npm Maintainer",
    "dockerhub_profile": "Docker Hub Profile",
    "pypi_profile": "PyPI Profile",
    "gravatar_profile": "Gravatar Profile",
    "gravatar_linked_account": "Gravatar Linked Account",
    "email_disposable": "Disposable Email Check",
    "email_spf": "Email SPF Record",
    "email_dmarc": "Email DMARC Policy",
    "ip_open_ports": "Open Ports (InternetDB)",
    "ip_hostnames": "Hostnames (InternetDB)",
    "ip_tags": "Host Tags (InternetDB)",
    "ip_software": "Detected Software / CPEs",
    "ip_reputation_greynoise": "GreyNoise Reputation",
    "ip_network_owner": "IP Network Owner (RDAP)",
    "ip_connection_type": "IP Connection & Proxy Intel",
    "domain_registration": "Domain RDAP Registration",
    "web_security_headers": "HTTPS Security Headers",
    "web_technology": "Web Server Technology",
    "identity_corroborated_name": "Corroborated Real Name",
    "identity_corroborated_location": "Corroborated Location",
    "identity_discovered_email": "Discovered Associated Email",
    "identity_linked_accounts": "Cross-Linked Accounts",
    "github_followers": "Followers",
    "github_following": "Following",
    "github_company": "Company",
    "github_blog": "Blog",
    "github_email": "Email",
    "github_twitter_username": "Twitter",
    "github_account_created": "Account Created",
    "github_html_url": "Profile URL",
    "github_repo": "Repository",
    # Email
    "data_breach": "Data Breach",
    "email_mx": "MX Record",
    "email_domain_age": "Domain Age",
    # Dark web
    "dark_web_mention": "Dark Web Mention",
    "paste_mention": "Paste Mention",
    # Image Recon findings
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
    "image_best_guess_label": "Best Guess Label",
    "image_face_detected": "Face Detected",
    "image_landmark": "Landmark",
    "image_detected_object": "Detected Object",
    "image_image_label": "Image Label",
    "image_safe_search_flag": "Safe Search Flag",
    "image_tineye_match": "TinEye Match",
    "image_tineye_summary": "TinEye Summary",
    "image_face_attribute": "Face Analysis",
    "image_related": "Related Content",
    "image_engine_error": "Engine Error",
    "image_match": "Image Match",
    "web_entity": "Web Entity",
    "web_page_match": "Web Page Match",
    "full_image_match": "Full Image Match",
    "best_guess_label": "Best Guess Label",
    "face_detected": "Face Detected",
    "landmark": "Landmark",
    "detected_object": "Detected Object",
    "image_label": "Image Label",
    "safe_search_flag": "Safe Search Flag",
    "tineye_match": "TinEye Match",
    "tineye_summary": "TinEye Summary",
    "knowledge_graph": "Knowledge Graph",
    "visual_match": "Visual Match",
    "exact_match": "Exact Match",
    "image_source": "Image Source",
    "site_match": "Site Match",
    "similar": "Similar Image",
    "browser_link": "Browser Link",
    # Image Recon v2.2 — local analysis engines
    "ai_detection": "AI Detection Verdict",
    "ai_detection_caveat": "AI Detection Notice",
    "ai_detection_signal": "AI Detection Signal",
    "ela_analysis": "Error Level Analysis",
    "ela_note": "ELA Note",
    "ocr_text": "OCR Text",
    "ocr_email": "OCR Extracted Email",
    "ocr_url": "OCR Extracted URL",
    "ocr_phone": "OCR Extracted Phone",
    "stegano_analysis": "Steganography Analysis",
    "stegano_alert": "Steganography Alert",
    "geo_coordinates": "GPS Coordinates",
    "geo_address": "Address (Reverse Geocode)",
    "geo_place": "Place Name",
    "geo_visual": "Visual Geolocation",
    "geo_visual_alt": "Visual Geolocation (Alt)",
    "face_match_result": "Face Match Result",
    "face_match_positive": "Face Match — Positive",
    "face_match_negative": "Face Match — Negative",
    # Correlation findings
    "email_match": "Email Correlation",
    "phone_match": "Phone Correlation",
    "username_match": "Username Correlation",
    "location_match": "Location Correlation",
    "bio_match": "Bio Text Similarity",
}

_DARK_WEB_SOURCES = {"Dark Web", "Ahmia.fi", "Ahmia.fi (Tor)", "Pastebin", "Paste.ee"}

_VERIFICATION_STYLES = {
    "verified": ("✓ VERIFIED", "#2E7D32", "#E6F4EA"),
    "rate_limited": ("⚠ RATE LIMITED", "#B26A00", "#FFF4E0"),
    "blocked_waf": ("⚠ BLOCKED / WAF", "#B26A00", "#FFF4E0"),
    "unverified_challenge": ("⚠ CHALLENGE", "#B26A00", "#FFF4E0"),
    "unverified": ("? UNVERIFIED", "#5C6B73", "#EEF1F4"),
}


def _parse_extra_json(raw) -> dict:
    """Safely parse finding.extra_json whether it is a dict or a JSON string."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _friendly_type_label(raw_type: str | None) -> str:
    if not raw_type:
        return "Finding"
    if raw_type in _FRIENDLY_LABELS:
        return _FRIENDLY_LABELS[raw_type]
    return raw_type.replace("_", " ").strip().title()


class CyberCard(QFrame):
    def __init__(self, finding, parent=None):
        super().__init__(parent)
        source = finding.source_name or "Unknown"
        color = _SOURCE_COLORS.get(source, _DEFAULT_COLOR)
        conf = (finding.confidence or "low").lower()
        is_dw = source in _DARK_WEB_SOURCES or "darkweb" in (finding.type or "").lower()
        extra = _parse_extra_json(getattr(finding, "extra_json", None))

        ver_status = extra.get("verification_status", "")
        http_status = extra.get("http_status")
        resp_time_s = extra.get("response_time_s")
        status_note = extra.get("status_note", "")

        # Public metadata for live search / filter in ScanPage
        self.source_name = source
        self.confidence_level = conf
        self.verification_status = ver_status or ("verified" if conf == "high" else "unverified")
        self.search_text = " ".join(
            str(x)
            for x in (
                source,
                finding.type or "",
                _friendly_type_label(finding.type),
                finding.value or "",
                finding.source_url or "",
                status_note,
            )
            if x
        ).lower()

        is_unverified_warn = ver_status in ("rate_limited", "blocked_waf", "unverified_challenge")
        if is_dw:
            border_color = "#A57E5A"
            bg_color = _lighter("#A57E5A", 0.82)
        elif is_unverified_warn:
            border_color = "#D49B4B"
            bg_color = "#FBF8F2"
        else:
            border_color = color
            bg_color = "#F7F6F2"

        self.setStyleSheet(f"""
            QFrame {{
                background: {bg_color};
                border-top: 2px solid {_lighter(border_color, 0.72)};
                border-left: 6px solid {border_color};
                border-bottom: 2px solid {_darker(border_color, 0.35)};
                border-right: 2px solid {_darker(border_color, 0.28)};
                border-radius: 12px;
                margin: 3px 0;
                padding: 2px;
            }}
        """)
        _card_shadow(self, blur=16, offset=3, alpha=65)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)

        # Header row: source badge + type + verification pill + confidence + copy button
        header = QHBoxLayout()
        header.setSpacing(8)

        src_badge = QLabel(f" {source} ")
        src_badge.setStyleSheet(f"""
            background: {color};
            color: #242424;
            font-size: 12px;
            font-weight: 800;
            font-family: Consolas;
            border: 1px solid {_darker(color, 0.28)};
            border-radius: 6px;
            padding: 3px 9px;
        """)
        src_badge.setMinimumHeight(26)
        header.addWidget(src_badge)

        type_lbl = QLabel(_friendly_type_label(finding.type))
        type_lbl.setStyleSheet(
            "font-size: 14px; color: #222222; font-weight: 700; "
            "font-family: 'Segoe UI', Arial, sans-serif; border: none; background: transparent;"
        )
        header.addWidget(type_lbl)

        if ver_status in _VERIFICATION_STYLES:
            v_label, v_fg, v_bg = _VERIFICATION_STYLES[ver_status]
            if http_status is not None and str(http_status).strip() != "":
                v_label = f"{v_label} · HTTP {http_status}"
            ver_badge = QLabel(f" {v_label} ")
            ver_badge.setStyleSheet(
                f"background: {v_bg}; color: {v_fg}; font-size: 11px; font-weight: 800; "
                f"font-family: Consolas; border: 1px solid {v_fg}; border-radius: 5px; padding: 2px 7px;"
            )
            header.addWidget(ver_badge)

        header.addStretch()

        conf_color = _CONF_COLORS.get(conf, "#707070")
        conf_lbl = QLabel(f" {conf.upper()} ")
        conf_lbl.setStyleSheet(
            f"font-size: 11px; color: {_darker(conf_color, 0.45)}; background: {_lighter(conf_color, 0.72)}; "
            f"font-family: Consolas; font-weight: 800; border: 1px solid {conf_color}; "
            f"border-radius: 5px; padding: 2px 7px;"
        )
        header.addWidget(conf_lbl)

        if is_dw:
            dw_badge = QLabel(" DARK WEB ")
            dw_badge.setStyleSheet(
                "background: #A57E5A; color: #FFFFFF; font-size: 11px; font-weight: 800; "
                "border: none; border-radius: 4px; padding: 3px 8px;"
            )
            header.addWidget(dw_badge)

        # Quick copy button
        copy_target = finding.source_url or finding.value or ""
        if copy_target:
            copy_btn = QPushButton("Copy")
            copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            copy_btn.setToolTip("Copy URL or value to clipboard")
            copy_btn.setFixedHeight(24)
            copy_btn.setStyleSheet("""
                QPushButton {
                    background: #EAE8E1; color: #3A3A3A; border: 1px solid #C8C4B8;
                    border-radius: 5px; padding: 2px 9px; font-size: 11px; font-weight: 600;
                }
                QPushButton:hover { background: #DCD9CF; color: #1A1A1A; }
            """)

            def _do_copy(_checked=False, text=copy_target, btn=copy_btn):
                cb = QApplication.clipboard()
                if cb is not None:
                    cb.setText(text)
                    btn.setText("Copied!")
                    QTimer.singleShot(1200, lambda: btn.setText("Copy"))

            copy_btn.clicked.connect(_do_copy)
            header.addWidget(copy_btn)

        layout.addLayout(header)

        # Value — crisp, readable, mouse-selectable text
        is_report = "report" in (finding.type or "") or "summary" in (finding.type or "")
        max_len = 2500 if is_report else 600
        raw_val = finding.value or ""
        value_text = raw_val[:max_len] + ("…" if len(raw_val) > max_len else "")
        value_lbl = QLabel(value_text)
        value_lbl.setWordWrap(True)
        value_lbl.setTextFormat(Qt.TextFormat.PlainText)
        value_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        font_family = (
            "Consolas" if "report" in (finding.type or "") else "'Segoe UI', Arial, sans-serif"
        )
        fs = "14px" if is_report else "14px"
        value_lbl.setStyleSheet(
            f"font-size: {fs}; color: #262626; font-family: {font_family}; "
            f"font-weight: 500; border: none; background: transparent;"
        )
        layout.addWidget(value_lbl)

        # Verification / timing note (human-readable explanation of HTTP 429/403/202 etc.)
        if status_note or resp_time_s is not None:
            note_parts = []
            if status_note:
                note_parts.append(status_note)
            if resp_time_s is not None:
                note_parts.append(f"Response: {resp_time_s}s")
            note_lbl = QLabel(" · ".join(note_parts))
            note_lbl.setWordWrap(True)
            note_lbl.setTextFormat(Qt.TextFormat.PlainText)
            note_color = "#8A5300" if is_unverified_warn else "#5E6860"
            note_lbl.setStyleSheet(
                f"font-size: 12px; color: {note_color}; font-family: 'Segoe UI', Arial, sans-serif; "
                f"font-style: italic; border: none; background: transparent;"
            )
            layout.addWidget(note_lbl)

        # Snippet from extra_json (populated for phone_web_mention / web search findings)
        snippet_text = extra.get("snippet", "")
        if snippet_text:
            snippet_lbl = QLabel(str(snippet_text)[:320])
            snippet_lbl.setWordWrap(True)
            snippet_lbl.setTextFormat(Qt.TextFormat.PlainText)
            snippet_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            snippet_lbl.setStyleSheet(
                "font-size: 12px; color: #555555; font-family: 'Segoe UI', Arial, sans-serif; "
                "font-style: italic; border: none; background: transparent;"
            )
            layout.addWidget(snippet_lbl)

        # Source URL (if present)
        if finding.source_url:
            display_url = unquote(finding.source_url)[:95]
            url_lbl = QLabel(
                f"<a href='{finding.source_url}' style='color:#5A4994; text-decoration: underline;'>{display_url}</a>"
            )
            url_lbl.setOpenExternalLinks(True)
            url_lbl.setStyleSheet(
                "font-size: 12px; font-family: Consolas; border: none; background: transparent;"
            )
            layout.addWidget(url_lbl)

        # Secondary URL (e.g. Telegram web link stored in extra_json)
        web_url = extra.get("web_url", "")
        if web_url:
            display_web = unquote(str(web_url))[:95]
            web_lbl = QLabel(
                f"<a href='{web_url}' style='color:#5A4994; text-decoration: underline;'>{display_web}</a>"
            )
            web_lbl.setOpenExternalLinks(True)
            web_lbl.setStyleSheet(
                "font-size: 12px; font-family: Consolas; border: none; background: transparent;"
            )
            layout.addWidget(web_lbl)
