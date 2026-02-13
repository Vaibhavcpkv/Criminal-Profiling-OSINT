# modules/timeline_generator.py
"""
Timeline Generator with Confidence Filtering + Dark Web Enhanced
"""

from app.db import SessionLocal
from app.models import Suspect, Finding
from datetime import datetime
from typing import List
import os
import json


def is_dark_web_finding(finding) -> bool:
    """Check if finding is from dark web sources"""
    dark_sources = [
        'ahmia.fi', 'torch', 'dark web', 'darkweb', 
        'pastebin', 'onion', 'breach', '.onion'
    ]
    
    source = (finding.source_name or '').lower()
    ftype = (finding.type or '').lower()
    
    return any(ds in source for ds in dark_sources) or 'darkweb' in ftype


def extract_onion_address(value: str) -> str:
    """Extract .onion address from value"""
    import re
    onion_pattern = r'([a-z2-7]{16,56}\.onion)'
    match = re.search(onion_pattern, value, re.IGNORECASE)
    return match.group(1) if match else None


def format_timeline_html(suspect_id: int, output_path: str = None, filter_confidence: bool = False) -> str:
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
            query = query.filter(Finding.confidence.in_(['high', 'medium']))
        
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
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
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
            background: white;
            border-radius: 15px;
            padding: 40px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            animation: slideInUp 0.6s ease-out;
        }}
        
        h1 {{
            color: #667eea;
            text-align: center;
            margin-bottom: 10px;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.1);
        }}
        
        .subtitle {{
            text-align: center;
            color: #666;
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
            background: linear-gradient(to bottom, #667eea, #764ba2);
            border-radius: 2px;
            box-shadow: 0 0 10px rgba(102, 126, 234, 0.5);
        }}
        
        .event {{
            position: relative;
            margin-bottom: 35px;
            padding: 20px;
            background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%);
            border-radius: 12px;
            border-left: 5px solid #667eea;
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
            border-left-color: #764ba2;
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
            background: linear-gradient(135deg, #667eea, #764ba2);
            border: 4px solid white;
            box-shadow: 0 0 0 4px rgba(102, 126, 234, 0.3);
            animation: pulse 2s infinite;
        }}
        
        .event-time {{
            color: #999;
            font-size: 13px;
            margin-bottom: 8px;
            font-weight: 500;
        }}
        
        .event-source {{
            display: inline-block;
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white;
            padding: 5px 12px;
            border-radius: 6px;
            font-size: 12px;
            margin-right: 10px;
            box-shadow: 0 2px 5px rgba(102, 126, 234, 0.3);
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
            color: #333;
            margin: 10px 0 5px 0;
            font-size: 16px;
        }}
        
        .event-value {{
            color: #555;
            word-wrap: break-word;
            line-height: 1.6;
            margin-top: 8px;
        }}
        
        .event-link {{
            font-size: 12px;
            color: #667eea;
            margin-top: 10px;
            display: block;
            text-decoration: none;
            transition: all 0.3s ease;
        }}
        
        .event.dark-web .event-link {{
            color: #ff6b6b;
        }}
        
        .event-link:hover {{
            color: #764ba2;
            text-decoration: underline;
            transform: translateX(5px);
        }}
        
        .stats {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 30px;
            text-align: center;
            box-shadow: 0 5px 15px rgba(102, 126, 234, 0.4);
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
    </style>
</head>
<body>
    <div class="container">
        <h1>🕒 OSINT Timeline</h1>
        <div class="subtitle">
            Target: <strong>{suspect.input_value}</strong> ({suspect.input_type.upper()})
            {"<br><span class='filter-badge'>🎯 HIGH CONFIDENCE FILTER ACTIVE</span>" if filter_confidence else ""}
        </div>
        
        {f'<div class="dark-web-alert">🌐 ⚠️ {dark_web_count} DARK WEB MENTIONS DETECTED ⚠️ 🌐</div>' if dark_web_count > 0 else ''}
        
        <div class="stats">
            <span>📊 Total Events: <strong>{len(findings)}</strong></span>
            <span>📅 Scan Date: <strong>{suspect.created_at.strftime('%Y-%m-%d')}</strong></span>
            {f'<span>🌐 Dark Web: <strong>{dark_web_count}</strong></span>' if dark_web_count > 0 else ''}
        </div>
        
        <div class="timeline">
"""
        
        # Add events
        for finding in findings:
            confidence_class = f"confidence-{finding.confidence or 'low'}"
            time_str = finding.captured_at.strftime('%Y-%m-%d %H:%M:%S')
            
            # Check if this is a dark web finding
            is_dark_web = is_dark_web_finding(finding)
            dark_web_class = "dark-web" if is_dark_web else ""
            
            # Extract .onion address if present
            onion_address = extract_onion_address(finding.value) if is_dark_web else None
            
            # Make source URL clickable
            source_link = ""
            if finding.source_url:
                source_link = f'<a href="{finding.source_url}" target="_blank" class="event-link">🔗 {finding.source_url}</a>'
            
            # Add .onion display
            onion_display = ""
            if onion_address:
                onion_display = f'<div class="onion-address">🧅 .onion: {onion_address}</div>'
            
            # Special badge for dark web
            dark_badge = '<span class="dark-web-badge">🌐 DARK WEB</span>' if is_dark_web else ''
            
            html += f"""
            <div class="event {dark_web_class}">
                <div class="event-time">⏰ {time_str}</div>
                {dark_badge}
                <span class="event-source">{finding.source_name or 'Unknown'}</span>
                <span class="confidence {confidence_class}">{(finding.confidence or 'low').upper()}</span>
                <div class="event-type">📌 {finding.type}</div>
                <div class="event-value">{finding.value[:300]}</div>
                {onion_display}
                {source_link}
            </div>
"""
        
        html += """
        </div>
    </div>
</body>
</html>
"""
        
        # Save to file
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"reports/timeline_{suspect.input_value}_{timestamp}.html"
        
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        
        return output_path
        
    finally:
        db.close()



def format_combined_timeline_html(suspect_ids: List[int], output_path: str = None, filter_confidence: bool = False) -> str:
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
            query = query.filter(Finding.confidence.in_(['high', 'medium']))
        
        all_findings = query.order_by(Finding.captured_at.desc()).all()
        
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
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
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
            background: white;
            border-radius: 15px;
            padding: 40px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            animation: slideInUp 0.6s ease-out;
        }}
        
        h1 {{
            color: #667eea;
            text-align: center;
            margin-bottom: 10px;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.1);
        }}
        
        .subtitle {{
            text-align: center;
            color: #666;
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
            color: #667eea;
            font-size: 16px;
        }}
        
        .target-badge {{
            display: inline-block;
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white;
            padding: 8px 16px;
            border-radius: 20px;
            margin: 8px 5px;
            font-size: 13px;
            font-weight: 500;
            box-shadow: 0 3px 8px rgba(102, 126, 234, 0.3);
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
            background: linear-gradient(to bottom, #667eea, #764ba2);
            border-radius: 2px;
            box-shadow: 0 0 10px rgba(102, 126, 234, 0.5);
        }}
        
        .event {{
            position: relative;
            margin-bottom: 35px;
            padding: 20px;
            background: linear-gradient(135deg, #f8f9fa 0%, #ffffff 100%);
            border-radius: 12px;
            border-left: 5px solid #667eea;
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
            border-left-color: #764ba2;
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
            background: linear-gradient(135deg, #667eea, #764ba2);
            border: 4px solid white;
            box-shadow: 0 0 0 4px rgba(102, 126, 234, 0.3);
            animation: pulse 2s infinite;
        }}
        
        .event-time {{
            color: #999;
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
            background: linear-gradient(135deg, #667eea, #764ba2);
            color: white;
            padding: 5px 12px;
            border-radius: 6px;
            font-size: 12px;
            margin-right: 10px;
            box-shadow: 0 2px 5px rgba(102, 126, 234, 0.3);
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
            color: #333;
            margin: 10px 0 5px 0;
            font-size: 16px;
        }}
        
        .event-value {{
            color: #555;
            word-wrap: break-word;
            line-height: 1.6;
            margin-top: 8px;
        }}
        
        .event-link {{
            font-size: 12px;
            color: #667eea;
            margin-top: 10px;
            display: block;
            text-decoration: none;
            transition: all 0.3s ease;
        }}
        
        .event.dark-web .event-link {{
            color: #ff6b6b;
        }}
        
        .event-link:hover {{
            color: #764ba2;
            text-decoration: underline;
            transform: translateX(5px);
        }}
        
        .stats {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 30px;
            text-align: center;
            box-shadow: 0 5px 15px rgba(102, 126, 234, 0.4);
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
    </style>
</head>
<body>
    <div class="container">
        <h1>🕒 Combined OSINT Timeline</h1>
        <div class="subtitle">
            Batch Scan - {len(suspects)} Targets
            {"<br><span class='filter-badge'>🎯 HIGH CONFIDENCE FILTER ACTIVE</span>" if filter_confidence else ""}
        </div>
        
        {f'<div class="dark-web-alert">🌐 ⚠️ {dark_web_count} DARK WEB MENTIONS DETECTED ACROSS ALL TARGETS ⚠️ 🌐</div>' if dark_web_count > 0 else ''}
        
        <div class="targets">
            <strong>🎯 Targets:</strong><br>
"""
        
        for suspect in suspects:
            html += f'<span class="target-badge">{suspect.input_value}</span>\n'
        
        html += f"""
        </div>
        
        <div class="stats">
            <span>📊 Total Events: <strong>{len(all_findings)}</strong></span>
            <span>👥 Targets: <strong>{len(suspects)}</strong></span>
            {f'<span>🌐 Dark Web: <strong>{dark_web_count}</strong></span>' if dark_web_count > 0 else ''}
        </div>
        
        <div class="timeline">
"""
        
        # Add events
        for finding in all_findings:
            suspect = suspect_map.get(finding.suspect_id)
            target_name = suspect.input_value if suspect else "Unknown"
            
            confidence_class = f"confidence-{finding.confidence or 'low'}"
            time_str = finding.captured_at.strftime('%Y-%m-%d %H:%M:%S')
            
            # Check if dark web
            is_dark_web = is_dark_web_finding(finding)
            dark_web_class = "dark-web" if is_dark_web else ""
            
            # Extract .onion
            onion_address = extract_onion_address(finding.value) if is_dark_web else None
            
            # Make source URL clickable
            source_link = ""
            if finding.source_url:
                source_link = f'<a href="{finding.source_url}" target="_blank" class="event-link">🔗 {finding.source_url}</a>'
            
            # Add .onion display
            onion_display = ""
            if onion_address:
                onion_display = f'<div class="onion-address">🧅 .onion: {onion_address}</div>'
            
            # Special badge for dark web
            dark_badge = '<span class="dark-web-badge">🌐 DARK WEB</span>' if is_dark_web else ''
            
            html += f"""
            <div class="event {dark_web_class}">
                <div class="event-time">⏰ {time_str}</div>
                <span class="event-target">👤 {target_name}</span>
                {dark_badge}
                <span class="event-source">{finding.source_name or 'Unknown'}</span>
                <span class="confidence {confidence_class}">{(finding.confidence or 'low').upper()}</span>
                <div class="event-type">📌 {finding.type}</div>
                <div class="event-value">{finding.value[:300]}</div>
                {onion_display}
                {source_link}
            </div>
"""
        
        html += """
        </div>
    </div>
</body>
</html>
"""
        
        # Save to file
        if not output_path:
            output_path = "reports/combined_timeline.html"
        
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        
        return output_path
        
    finally:
        db.close()
