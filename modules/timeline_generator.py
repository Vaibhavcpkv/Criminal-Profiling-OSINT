# modules/timeline_generator.py
"""
Timeline Generator with Confidence Filtering + Dark Web Enhanced
Includes: friendly type labels, extra_json snippets, value truncation,
search/filter controls, consistent timestamps.
"""

import html as html_mod
import json as json_mod
import os
from datetime import datetime
from typing import List
from urllib.parse import unquote

from app.db import SessionLocal
from app.models import Finding, Suspect
from utils.dark_web_utils import extract_onion_address, is_dark_web_finding

# ── Friendly label mapping (mirrors cyber_card.py _FRIENDLY_LABELS) ──────────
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
    # Image Recon v2.2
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
    "face_match_positive": "Face Match -- Positive",
    "face_match_negative": "Face Match -- Negative",
    # Correlation findings
    "email_match": "Email Correlation",
    "phone_match": "Phone Correlation",
    "username_match": "Username Correlation",
    "location_match": "Location Correlation",
    "bio_match": "Bio Text Similarity",
}


def _humanize_type(raw_type: str) -> str:
    """Return a friendly label for a finding type, falling back to the raw type."""
    return _FRIENDLY_LABELS.get(raw_type, raw_type) or "Unknown"


def _safe_confidence(raw) -> str:
    """Normalise confidence to one of high/medium/low."""
    if isinstance(raw, str) and raw.lower() in ("high", "medium", "low"):
        return raw.lower()
    return "low"


_VALUE_TRUNCATE_LEN = 300  # Characters before truncation


def _format_finding_value(value: str, finding_type: str) -> str:
    """HTML-escape a finding value and render it readably.

    For structured reports (phone_report, email_report, etc.) that use
    newline-separated key: value lines, render as a nice definition list.
    For short single-line values, just escape and return.
    Long values are truncated with an expand/collapse toggle.
    """
    if not value:
        return ""

    escaped = html_mod.escape(value)

    # Multi-line structured reports → formatted HTML (no truncation for reports)
    if "\n" in value:
        lines = escaped.split("\n")
        parts = []
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            # Section headers (all-caps lines ending with colon)
            if stripped.endswith(":") and stripped == stripped.upper():
                parts.append(
                    f'<strong style="color:#7B68AE; display:block; margin-top:8px;">{stripped}</strong>'
                )
            else:
                parts.append(f'<span style="display:block; padding-left:12px;">{stripped}</span>')
        return "\n".join(parts)

    # Truncate long single-line values
    if len(escaped) > _VALUE_TRUNCATE_LEN:
        short = escaped[:_VALUE_TRUNCATE_LEN]
        rest = escaped[_VALUE_TRUNCATE_LEN:]
        uid = abs(hash(value)) % 10**8
        return (
            f'{short}<span id="more-{uid}" style="display:none">{rest}</span>'
            f'<a href="javascript:void(0)" onclick="var s=document.getElementById(\'more-{uid}\').style;'
            f"s.display=s.display==='none'?'inline':'none';this.textContent=s.display==='none'?'... show more':'show less';"
            f'" style="color:#7B68AE; font-size:12px; margin-left:4px;">... show more</a>'
        )

    return escaped


def _format_extra_json_snippet(extra_json) -> str:
    """Render a compact snippet from extra_json for the timeline card."""
    if not extra_json or not isinstance(extra_json, dict):
        return ""

    # Pick the most informative keys to show
    _SKIP_KEYS = {"alert", "stegano_extracted", "metadata_alerts"}
    parts = []
    for key, val in extra_json.items():
        if key.startswith("_") or key in _SKIP_KEYS:
            continue
        if isinstance(val, (list, dict)):
            continue  # Too complex for a snippet
        sval = str(val)
        if len(sval) > 120:
            sval = sval[:120] + "..."
        friendly_key = key.replace("_", " ").title()
        parts.append(f"<b>{html_mod.escape(friendly_key)}:</b> {html_mod.escape(sval)}")
        if len(parts) >= 4:
            break
    if not parts:
        return ""
    return '<div class="extra-snippet">' + " &bull; ".join(parts) + "</div>"


def format_timeline_html(
    suspect_id: int, output_path: str = None, filter_confidence: bool = False
) -> str:
    """
    Generate HTML timeline for a single suspect with DARK WEB ENHANCEMENTS

    Args:
        suspect_id: Suspect database ID
        output_path: Custom output path (optional)
        filter_confidence: If True, show only high/medium confidence findings
    """
    db = SessionLocal()
    try:
        suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()

        if not suspect:
            raise ValueError(f"Suspect {suspect_id} not found")

        # Get findings with optional filter
        query = db.query(Finding).filter(Finding.suspect_id == suspect_id)

        if filter_confidence:
            query = query.filter(Finding.confidence.in_(["high", "medium"]))

        findings = query.order_by(Finding.captured_at.asc()).all()

        if not findings:
            raise ValueError(f"No findings for suspect {suspect_id}")

        # Count dark web findings
        dark_web_count = sum(1 for f in findings if is_dark_web_finding(f))

        # Build HTML
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Timeline - {suspect.input_value}</title>
    <meta charset="UTF-8">
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #E0DCD1;
            min-height: 100vh;
            padding: 40px 20px;
            animation: fadeIn 0.5s ease-in;
        }}

        @keyframes fadeIn {{
            from {{ opacity: 0; }}
            to {{ opacity: 1; }}
        }}

        @keyframes slideInUp {{
            from {{
                opacity: 0;
                transform: translateY(30px);
            }}
            to {{
                opacity: 1;
                transform: translateY(0);
            }}
        }}

        @keyframes pulse {{
            0%, 100% {{ transform: scale(1); }}
            50% {{ transform: scale(1.1); }}
        }}

        @keyframes glowRed {{
            0%, 100% {{ box-shadow: 0 0 10px rgba(139, 0, 0, 0.5); }}
            50% {{ box-shadow: 0 0 20px rgba(220, 20, 60, 0.8); }}
        }}

        .container {{
            max-width: 1000px;
            margin: 0 auto;
            background: #F5F4F0;
            border-radius: 15px;
            padding: 40px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            animation: slideInUp 0.6s ease-out;
        }}

        h1 {{
            color: #7B68AE;
            text-align: center;
            margin-bottom: 10px;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.1);
        }}

        .subtitle {{
            text-align: center;
            color: #606060;
            margin-bottom: 30px;
            font-size: 1.1em;
        }}

        .filter-badge {{
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
            color: white;
            padding: 8px 20px;
            border-radius: 25px;
            font-size: 13px;
            font-weight: bold;
            display: inline-block;
            margin-top: 10px;
            animation: pulse 2s infinite;
        }}

        .timeline {{
            position: relative;
            padding-left: 60px;
            margin-top: 40px;
        }}

        .timeline::before {{
            content: '';
            position: absolute;
            left: 25px;
            top: 0;
            bottom: 0;
            width: 4px;
            background: #7B68AE;
            border-radius: 2px;
            box-shadow: 0 0 10px rgba(123, 104, 174, 0.4);
        }}

        .event {{
            position: relative;
            margin-bottom: 35px;
            padding: 20px;
            background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%);
            border-radius: 12px;
            border-left: 5px solid #97A396;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
            transition: all 0.3s ease;
            animation: slideInUp 0.5s ease-out backwards;
        }}

        /* 🌐 DARK WEB SPECIAL STYLING */
        .event.dark-web {{
            background: linear-gradient(135deg, #2a0000 0%, #1a0000 100%);
            border-left: 5px solid #dc143c;
            box-shadow: 0 5px 20px rgba(220, 20, 60, 0.4);
            animation: slideInUp 0.5s ease-out backwards, glowRed 3s infinite;
            color: #fff;
        }}

        .event.dark-web .event-time,
        .event.dark-web .event-type,
        .event.dark-web .event-value {{
            color: #fff !important;
        }}

        .event.dark-web::before {{
            background: linear-gradient(135deg, #dc143c, #8b0000);
            border-color: #2a0000;
            box-shadow: 0 0 15px rgba(220, 20, 60, 0.8);
        }}

        .onion-address {{
            background: rgba(220, 20, 60, 0.2);
            padding: 8px 12px;
            border-radius: 6px;
            margin-top: 10px;
            font-family: 'Courier New', monospace;
            font-size: 11px;
            color: #dc143c;
            word-break: break-all;
            border: 1px solid rgba(220, 20, 60, 0.3);
        }}

        .dark-web-badge {{
            background: linear-gradient(135deg, #dc143c, #8b0000);
            color: white;
            padding: 6px 14px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: bold;
            display: inline-block;
            margin-right: 10px;
            box-shadow: 0 3px 8px rgba(220, 20, 60, 0.4);
            animation: pulse 2s infinite;
        }}

        .event:nth-child(1) {{ animation-delay: 0.1s; }}
        .event:nth-child(2) {{ animation-delay: 0.15s; }}
        .event:nth-child(3) {{ animation-delay: 0.2s; }}
        .event:nth-child(4) {{ animation-delay: 0.25s; }}
        .event:nth-child(5) {{ animation-delay: 0.3s; }}

        .event:hover {{
            transform: translateX(10px);
            box-shadow: 0 8px 25px rgba(0,0,0,0.15);
            border-left-color: #7B68AE;
        }}

        .event.dark-web:hover {{
            transform: translateX(10px) scale(1.02);
            box-shadow: 0 8px 30px rgba(220, 20, 60, 0.6);
        }}

        .event::before {{
            content: '';
            position: absolute;
            left: -46px;
            top: 25px;
            width: 18px;
            height: 18px;
            border-radius: 50%;
            background: #7B68AE;
            border: 4px solid #F5F4F0;
            box-shadow: 0 0 0 4px rgba(123, 104, 174, 0.25);
            animation: pulse 2s infinite;
        }}

        .event-time {{
            color: #606060;
            font-size: 13px;
            margin-bottom: 8px;
            font-weight: 500;
        }}

        .event-source {{
            display: inline-block;
            background: #7B68AE;
            color: white;
            padding: 5px 12px;
            border-radius: 6px;
            font-size: 12px;
            margin-right: 10px;
            box-shadow: 0 2px 5px rgba(123, 104, 174, 0.3);
        }}

        .confidence {{
            display: inline-block;
            padding: 5px 12px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: bold;
            text-transform: uppercase;
        }}

        .confidence-high {{
            background: linear-gradient(135deg, #11998e, #38ef7d);
            color: white;
            box-shadow: 0 2px 5px rgba(56, 239, 125, 0.3);
        }}

        .confidence-medium {{
            background: linear-gradient(135deg, #f093fb, #f5576c);
            color: white;
            box-shadow: 0 2px 5px rgba(245, 87, 108, 0.3);
        }}

        .confidence-low {{
            background: #6c757d;
            color: white;
        }}

        .event-type {{
            font-weight: bold;
            color: #2A2A2A;
            margin: 10px 0 5px 0;
            font-size: 16px;
        }}

        .event-value {{
            color: #3A3A3A;
            word-wrap: break-word;
            line-height: 1.6;
            margin-top: 8px;
        }}

        .event-link {{
            font-size: 12px;
            color: #7B68AE;
            margin-top: 10px;
            display: block;
            text-decoration: none;
            transition: all 0.3s ease;
        }}

        .event.dark-web .event-link {{
            color: #ff6b6b;
        }}

        .event-link:hover {{
            color: #7B68AE;
            text-decoration: underline;
            transform: translateX(5px);
        }}

        .stats {{
            background: #7B68AE;
            color: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 30px;
            text-align: center;
            box-shadow: 0 5px 15px rgba(123, 104, 174, 0.4);
        }}

        .stats span {{
            display: inline-block;
            margin: 0 20px;
            font-size: 15px;
            font-weight: 500;
        }}

        .stats strong {{
            font-size: 20px;
        }}

        .dark-web-alert {{
            background: linear-gradient(135deg, #dc143c, #8b0000);
            color: white;
            padding: 15px;
            border-radius: 10px;
            margin-bottom: 20px;
            text-align: center;
            font-weight: bold;
            box-shadow: 0 5px 15px rgba(220, 20, 60, 0.4);
            animation: pulse 2s infinite;
        }}

        a {{
            color: inherit;
            transition: all 0.3s ease;
        }}

        /* Extra-JSON snippet row */
        .extra-snippet {{
            font-size: 12px;
            color: #707070;
            margin-top: 6px;
            padding: 6px 10px;
            background: rgba(123, 104, 174, 0.06);
            border-radius: 6px;
            line-height: 1.5;
        }}
        .extra-snippet b {{
            color: #7B68AE;
        }}

        /* Search / filter bar */
        .toolbar {{
            display: flex;
            gap: 12px;
            margin-bottom: 24px;
            flex-wrap: wrap;
            align-items: center;
        }}
        .toolbar input[type="text"] {{
            flex: 1;
            min-width: 200px;
            padding: 10px 14px;
            border: 2px solid #D0CCC5;
            border-radius: 8px;
            font-size: 14px;
            outline: none;
            transition: border-color 0.3s;
        }}
        .toolbar input[type="text"]:focus {{
            border-color: #7B68AE;
        }}
        .toolbar select {{
            padding: 10px 14px;
            border: 2px solid #D0CCC5;
            border-radius: 8px;
            font-size: 14px;
            outline: none;
            cursor: pointer;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🕒 OSINT Timeline</h1>
        <div class="subtitle">
            Target: <strong>{suspect.input_value}</strong> ({suspect.input_type.upper()})
            {"<br><span class='filter-badge'>🎯 HIGH CONFIDENCE FILTER ACTIVE</span>" if filter_confidence else ""}
        </div>

        {f'<div class="dark-web-alert">🌐 ⚠️ {dark_web_count} DARK WEB MENTIONS DETECTED ⚠️ 🌐</div>' if dark_web_count > 0 else ""}

        <div class="stats">
            <span>📊 Total Events: <strong>{len(findings)}</strong></span>
            <span>📅 Scan Date: <strong>{suspect.created_at.strftime("%Y-%m-%d")}</strong></span>
            {f"<span>🌐 Dark Web: <strong>{dark_web_count}</strong></span>" if dark_web_count > 0 else ""}
        </div>

        <div class="toolbar">
            <input type="text" id="searchBox" placeholder="Search findings..." oninput="filterTimeline()">
            <select id="confFilter" onchange="filterTimeline()">
                <option value="all">All Confidence</option>
                <option value="high">High Only</option>
                <option value="medium">Medium + High</option>
                <option value="low">Low Only</option>
            </select>
        </div>

        <div class="timeline" id="timeline">
"""

        # Add events
        for finding in findings:
            conf = _safe_confidence(finding.confidence)
            confidence_class = f"confidence-{conf}"
            time_str = (
                finding.captured_at.strftime("%Y-%m-%d %H:%M:%S") if finding.captured_at else ""
            )

            # Check if this is a dark web finding
            is_dark_web = is_dark_web_finding(finding)
            dark_web_class = "dark-web" if is_dark_web else ""

            # Extract .onion address if present
            onion_address = extract_onion_address(finding.value) if is_dark_web else None

            # Make source URL clickable
            source_link = ""
            if finding.source_url:
                display_url = html_mod.escape(unquote(finding.source_url))
                source_link = f'<a href="{html_mod.escape(finding.source_url)}" target="_blank" class="event-link">🔗 {display_url}</a>'

            # Add .onion display
            onion_display = ""
            if onion_address:
                onion_display = f'<div class="onion-address">🧅 .onion: {onion_address}</div>'

            # Special badge for dark web
            dark_badge = '<span class="dark-web-badge">🌐 DARK WEB</span>' if is_dark_web else ""

            safe_value = _format_finding_value(finding.value, finding.type)
            friendly_type = _humanize_type(finding.type)
            extra_snippet = _format_extra_json_snippet(finding.extra_json)

            html += f"""
            <div class="event {dark_web_class}" data-confidence="{conf}" data-text="{html_mod.escape((finding.value or "") + " " + (finding.source_name or "") + " " + (finding.type or ""))}">
                <div class="event-time">⏰ {time_str}</div>
                {dark_badge}
                <span class="event-source">{html_mod.escape(finding.source_name or "Unknown")}</span>
                <span class="confidence {confidence_class}">{conf.upper()}</span>
                <div class="event-type">📌 {html_mod.escape(friendly_type)}</div>
                <div class="event-value">{safe_value}</div>
                {extra_snippet}
                {onion_display}
                {source_link}
            </div>
"""

        html += """
        </div>
    </div>
    <script>
    function filterTimeline() {
        var q = document.getElementById('searchBox').value.toLowerCase();
        var cf = document.getElementById('confFilter').value;
        var events = document.querySelectorAll('#timeline .event');
        events.forEach(function(ev) {
            var text = (ev.getAttribute('data-text') || '').toLowerCase();
            var conf = ev.getAttribute('data-confidence') || 'low';
            var matchText = !q || text.indexOf(q) !== -1;
            var matchConf = cf === 'all'
                || (cf === 'high' && conf === 'high')
                || (cf === 'medium' && (conf === 'high' || conf === 'medium'))
                || (cf === 'low' && conf === 'low');
            ev.style.display = (matchText && matchConf) ? '' : 'none';
        });
    }
    </script>
</body>
</html>
"""

        # Save to file
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"reports/timeline_{suspect.input_value}_{timestamp}.html"

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return output_path

    finally:
        db.close()


def format_combined_timeline_html(
    suspect_ids: List[int], output_path: str = None, filter_confidence: bool = False
) -> str:
    """
    Generate combined HTML timeline for multiple suspects (batch scan) with DARK WEB ENHANCEMENTS

    Args:
        suspect_ids: List of suspect database IDs
        output_path: Custom output path (optional)
        filter_confidence: If True, show only high/medium confidence findings
    """
    db = SessionLocal()
    try:
        suspects = db.query(Suspect).filter(Suspect.id.in_(suspect_ids)).all()

        if not suspects:
            raise ValueError("No suspects found")

        # Get findings for all suspects with optional filter
        query = db.query(Finding).filter(Finding.suspect_id.in_(suspect_ids))

        if filter_confidence:
            query = query.filter(Finding.confidence.in_(["high", "medium"]))

        all_findings = query.order_by(Finding.captured_at.asc()).all()

        if not all_findings:
            raise ValueError("No findings for batch scan")

        # Create suspect lookup
        suspect_map = {s.id: s for s in suspects}

        # Count dark web findings
        dark_web_count = sum(1 for f in all_findings if is_dark_web_finding(f))

        # Build HTML (similar structure with dark web enhancements)
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Combined Timeline - {len(suspects)} Targets</title>
    <meta charset="UTF-8">
    <style>
        /* [SAME STYLES AS ABOVE - Including dark web styles] */
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #E0DCD1;
            min-height: 100vh;
            padding: 40px 20px;
            animation: fadeIn 0.5s ease-in;
        }}

        @keyframes fadeIn {{
            from {{ opacity: 0; }}
            to {{ opacity: 1; }}
        }}

        @keyframes slideInUp {{
            from {{
                opacity: 0;
                transform: translateY(30px);
            }}
            to {{
                opacity: 1;
                transform: translateY(0);
            }}
        }}

        @keyframes pulse {{
            0%, 100% {{ transform: scale(1); }}
            50% {{ transform: scale(1.1); }}
        }}

        @keyframes glowRed {{
            0%, 100% {{ box-shadow: 0 0 10px rgba(139, 0, 0, 0.5); }}
            50% {{ box-shadow: 0 0 20px rgba(220, 20, 60, 0.8); }}
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: #F5F4F0;
            border-radius: 15px;
            padding: 40px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            animation: slideInUp 0.6s ease-out;
        }}

        h1 {{
            color: #7B68AE;
            text-align: center;
            margin-bottom: 10px;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.1);
        }}

        .subtitle {{
            text-align: center;
            color: #606060;
            margin-bottom: 30px;
            font-size: 1.1em;
        }}

        .filter-badge {{
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
            color: white;
            padding: 8px 20px;
            border-radius: 25px;
            font-size: 13px;
            font-weight: bold;
            display: inline-block;
            margin-top: 10px;
            animation: pulse 2s infinite;
        }}

        .targets {{
            background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%);
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 25px;
            box-shadow: 0 3px 10px rgba(0,0,0,0.1);
        }}

        .targets strong {{
            color: #7B68AE;
            font-size: 16px;
        }}

        .target-badge {{
            display: inline-block;
            background: #7B68AE;
            color: white;
            padding: 8px 16px;
            border-radius: 20px;
            margin: 8px 5px;
            font-size: 13px;
            font-weight: 500;
            box-shadow: 0 3px 8px rgba(123, 104, 174, 0.3);
        }}

        .timeline {{
            position: relative;
            padding-left: 60px;
            margin-top: 40px;
        }}

        .timeline::before {{
            content: '';
            position: absolute;
            left: 25px;
            top: 0;
            bottom: 0;
            width: 4px;
            background: #7B68AE;
            border-radius: 2px;
            box-shadow: 0 0 10px rgba(123, 104, 174, 0.4);
        }}

        .event {{
            position: relative;
            margin-bottom: 35px;
            padding: 20px;
            background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%);
            border-radius: 12px;
            border-left: 5px solid #97A396;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
            transition: all 0.3s ease;
            animation: slideInUp 0.5s ease-out backwards;
        }}

        /* 🌐 DARK WEB SPECIAL STYLING */
        .event.dark-web {{
            background: linear-gradient(135deg, #2a0000 0%, #1a0000 100%);
            border-left: 5px solid #dc143c;
            box-shadow: 0 5px 20px rgba(220, 20, 60, 0.4);
            animation: slideInUp 0.5s ease-out backwards, glowRed 3s infinite;
            color: #fff;
        }}

        .event.dark-web .event-time,
        .event.dark-web .event-type,
        .event.dark-web .event-value,
        .event.dark-web .event-target {{
            color: #fff !important;
        }}

        .event.dark-web::before {{
            background: linear-gradient(135deg, #dc143c, #8b0000);
            border-color: #2a0000;
            box-shadow: 0 0 15px rgba(220, 20, 60, 0.8);
        }}

        .onion-address {{
            background: rgba(220, 20, 60, 0.2);
            padding: 8px 12px;
            border-radius: 6px;
            margin-top: 10px;
            font-family: 'Courier New', monospace;
            font-size: 11px;
            color: #dc143c;
            word-break: break-all;
            border: 1px solid rgba(220, 20, 60, 0.3);
        }}

        .dark-web-badge {{
            background: linear-gradient(135deg, #dc143c, #8b0000);
            color: white;
            padding: 6px 14px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: bold;
            display: inline-block;
            margin-right: 10px;
            box-shadow: 0 3px 8px rgba(220, 20, 60, 0.4);
            animation: pulse 2s infinite;
        }}

        .event:nth-child(1) {{ animation-delay: 0.1s; }}
        .event:nth-child(2) {{ animation-delay: 0.15s; }}
        .event:nth-child(3) {{ animation-delay: 0.2s; }}
        .event:nth-child(4) {{ animation-delay: 0.25s; }}
        .event:nth-child(5) {{ animation-delay: 0.3s; }}

        .event:hover {{
            transform: translateX(10px);
            box-shadow: 0 8px 25px rgba(0,0,0,0.15);
            border-left-color: #7B68AE;
        }}

        .event.dark-web:hover {{
            transform: translateX(10px) scale(1.02);
            box-shadow: 0 8px 30px rgba(220, 20, 60, 0.6);
        }}

        .event::before {{
            content: '';
            position: absolute;
            left: -46px;
            top: 25px;
            width: 18px;
            height: 18px;
            border-radius: 50%;
            background: #7B68AE;
            border: 4px solid #F5F4F0;
            box-shadow: 0 0 0 4px rgba(123, 104, 174, 0.25);
            animation: pulse 2s infinite;
        }}

        .event-time {{
            color: #606060;
            font-size: 13px;
            margin-bottom: 8px;
            font-weight: 500;
        }}

        .event-target {{
            display: inline-block;
            background: linear-gradient(135deg, #f093fb, #f5576c);
            color: white;
            padding: 5px 12px;
            border-radius: 6px;
            font-size: 12px;
            margin-right: 10px;
            font-weight: bold;
            box-shadow: 0 2px 5px rgba(245, 87, 108, 0.3);
        }}

        .event-source {{
            display: inline-block;
            background: #7B68AE;
            color: white;
            padding: 5px 12px;
            border-radius: 6px;
            font-size: 12px;
            margin-right: 10px;
            box-shadow: 0 2px 5px rgba(123, 104, 174, 0.3);
        }}

        .confidence {{
            display: inline-block;
            padding: 5px 12px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: bold;
            text-transform: uppercase;
        }}

        .confidence-high {{
            background: linear-gradient(135deg, #11998e, #38ef7d);
            color: white;
            box-shadow: 0 2px 5px rgba(56, 239, 125, 0.3);
        }}

        .confidence-medium {{
            background: linear-gradient(135deg, #f093fb, #f5576c);
            color: white;
            box-shadow: 0 2px 5px rgba(245, 87, 108, 0.3);
        }}

        .confidence-low {{
            background: #6c757d;
            color: white;
        }}

        .event-type {{
            font-weight: bold;
            color: #2A2A2A;
            margin: 10px 0 5px 0;
            font-size: 16px;
        }}

        .event-value {{
            color: #3A3A3A;
            word-wrap: break-word;
            line-height: 1.6;
            margin-top: 8px;
        }}

        .event-link {{
            font-size: 12px;
            color: #7B68AE;
            margin-top: 10px;
            display: block;
            text-decoration: none;
            transition: all 0.3s ease;
        }}

        .event.dark-web .event-link {{
            color: #ff6b6b;
        }}

        .event-link:hover {{
            color: #7B68AE;
            text-decoration: underline;
            transform: translateX(5px);
        }}

        .stats {{
            background: #7B68AE;
            color: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 30px;
            text-align: center;
            box-shadow: 0 5px 15px rgba(123, 104, 174, 0.4);
        }}

        .stats span {{
            display: inline-block;
            margin: 0 20px;
            font-size: 15px;
            font-weight: 500;
        }}

        .stats strong {{
            font-size: 20px;
        }}

        .dark-web-alert {{
            background: linear-gradient(135deg, #dc143c, #8b0000);
            color: white;
            padding: 15px;
            border-radius: 10px;
            margin-bottom: 20px;
            text-align: center;
            font-weight: bold;
            box-shadow: 0 5px 15px rgba(220, 20, 60, 0.4);
            animation: pulse 2s infinite;
        }}

        a {{
            color: inherit;
            transition: all 0.3s ease;
        }}

        /* Extra-JSON snippet row */
        .extra-snippet {{
            font-size: 12px;
            color: #707070;
            margin-top: 6px;
            padding: 6px 10px;
            background: rgba(123, 104, 174, 0.06);
            border-radius: 6px;
            line-height: 1.5;
        }}
        .extra-snippet b {{
            color: #7B68AE;
        }}

        /* Search / filter bar */
        .toolbar {{
            display: flex;
            gap: 12px;
            margin-bottom: 24px;
            flex-wrap: wrap;
            align-items: center;
        }}
        .toolbar input[type="text"] {{
            flex: 1;
            min-width: 200px;
            padding: 10px 14px;
            border: 2px solid #D0CCC5;
            border-radius: 8px;
            font-size: 14px;
            outline: none;
            transition: border-color 0.3s;
        }}
        .toolbar input[type="text"]:focus {{
            border-color: #7B68AE;
        }}
        .toolbar select {{
            padding: 10px 14px;
            border: 2px solid #D0CCC5;
            border-radius: 8px;
            font-size: 14px;
            outline: none;
            cursor: pointer;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🕒 Combined OSINT Timeline</h1>
        <div class="subtitle">
            Batch Scan - {len(suspects)} Targets
            {"<br><span class='filter-badge'>🎯 HIGH CONFIDENCE FILTER ACTIVE</span>" if filter_confidence else ""}
        </div>

        {f'<div class="dark-web-alert">🌐 ⚠️ {dark_web_count} DARK WEB MENTIONS DETECTED ACROSS ALL TARGETS ⚠️ 🌐</div>' if dark_web_count > 0 else ""}

        <div class="targets">
            <strong>🎯 Targets:</strong><br>
"""

        for suspect in suspects:
            html += f'<span class="target-badge">{html_mod.escape(suspect.input_value)}</span>\n'

        html += f"""
        </div>

        <div class="stats">
            <span>📊 Total Events: <strong>{len(all_findings)}</strong></span>
            <span>👥 Targets: <strong>{len(suspects)}</strong></span>
            {f"<span>🌐 Dark Web: <strong>{dark_web_count}</strong></span>" if dark_web_count > 0 else ""}
        </div>

        <div class="toolbar">
            <input type="text" id="searchBox" placeholder="Search findings..." oninput="filterTimeline()">
            <select id="confFilter" onchange="filterTimeline()">
                <option value="all">All Confidence</option>
                <option value="high">High Only</option>
                <option value="medium">Medium + High</option>
                <option value="low">Low Only</option>
            </select>
        </div>

        <div class="timeline" id="timeline">
"""

        # Add events
        for finding in all_findings:
            suspect = suspect_map.get(finding.suspect_id)
            target_name = suspect.input_value if suspect else "Unknown"

            conf = _safe_confidence(finding.confidence)
            confidence_class = f"confidence-{conf}"
            time_str = (
                finding.captured_at.strftime("%Y-%m-%d %H:%M:%S") if finding.captured_at else ""
            )

            # Check if dark web
            is_dark_web = is_dark_web_finding(finding)
            dark_web_class = "dark-web" if is_dark_web else ""

            # Extract .onion
            onion_address = extract_onion_address(finding.value) if is_dark_web else None

            # Make source URL clickable
            source_link = ""
            if finding.source_url:
                display_url = html_mod.escape(unquote(finding.source_url))
                source_link = f'<a href="{html_mod.escape(finding.source_url)}" target="_blank" class="event-link">🔗 {display_url}</a>'

            # Add .onion display
            onion_display = ""
            if onion_address:
                onion_display = f'<div class="onion-address">🧅 .onion: {onion_address}</div>'

            # Special badge for dark web
            dark_badge = '<span class="dark-web-badge">🌐 DARK WEB</span>' if is_dark_web else ""

            safe_value = _format_finding_value(finding.value, finding.type)
            friendly_type = _humanize_type(finding.type)
            extra_snippet = _format_extra_json_snippet(finding.extra_json)

            html += f"""
            <div class="event {dark_web_class}" data-confidence="{conf}" data-text="{html_mod.escape((finding.value or "") + " " + (finding.source_name or "") + " " + (finding.type or "") + " " + target_name)}">
                <div class="event-time">⏰ {time_str}</div>
                <span class="event-target">👤 {html_mod.escape(target_name)}</span>
                {dark_badge}
                <span class="event-source">{html_mod.escape(finding.source_name or "Unknown")}</span>
                <span class="confidence {confidence_class}">{conf.upper()}</span>
                <div class="event-type">📌 {html_mod.escape(friendly_type)}</div>
                <div class="event-value">{safe_value}</div>
                {extra_snippet}
                {onion_display}
                {source_link}
            </div>
"""

        html += """
        </div>
    </div>
    <script>
    function filterTimeline() {
        var q = document.getElementById('searchBox').value.toLowerCase();
        var cf = document.getElementById('confFilter').value;
        var events = document.querySelectorAll('#timeline .event');
        events.forEach(function(ev) {
            var text = (ev.getAttribute('data-text') || '').toLowerCase();
            var conf = ev.getAttribute('data-confidence') || 'low';
            var matchText = !q || text.indexOf(q) !== -1;
            var matchConf = cf === 'all'
                || (cf === 'high' && conf === 'high')
                || (cf === 'medium' && (conf === 'high' || conf === 'medium'))
                || (cf === 'low' && conf === 'low');
            ev.style.display = (matchText && matchConf) ? '' : 'none';
        });
    }
    </script>
</body>
</html>
"""

        # Save to file
        if not output_path:
            output_path = "reports/combined_timeline.html"

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return output_path

    finally:
        db.close()
