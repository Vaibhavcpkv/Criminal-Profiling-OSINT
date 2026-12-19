"""
Graph Generator v2 — D3.js v7 Force-Directed Graph
Replaces PyVis. Generates self-contained HTML with embedded D3 v7 IIFE.
Opens in-GUI via QWebEngineView (same pattern as timeline_generator).
"""

import hashlib
import json
import os
import time
from collections import Counter
from pathlib import Path
from typing import List

from app.db import SessionLocal
from app.models import Finding, Suspect
from modules.correlation_engine import analyze_correlations
from modules.entity_extractor import extract_from_findings
from utils.dark_web_utils import DARK_WEB_SOURCES, extract_onion_address, is_dark_web_finding

BASE_DIR = Path(__file__).resolve().parent.parent
D3_PATH = Path(__file__).resolve().parent / "d3.v7.min.js"
REPORTS_DIR = BASE_DIR / "reports"

_PLATFORM_CAT = {
    "Twitter": "social",
    "Reddit": "social",
    "Instagram": "social",
    "Snapchat": "social",
    "Telegram": "social",
    "Discord": "social",
    "Twitch": "social",
    "LinkedIn": "social",
    "Pinterest": "social",
    "GitHub": "technical",
    "IP Profiler": "technical",
    "ipinfo.io": "technical",
    "Shodan": "technical",
    "DNS": "technical",
    "WHOIS": "technical",
    "crt.sh": "technical",
    "Domain Profiler": "technical",
    "HIBP": "breach",
    "HIBP Pastes": "breach",
    "IntelX": "breach",
    "EmailRep": "breach",
    "Holehe": "breach",
    "Breach Monitoring": "breach",
    "Sherlock": "search",
    "Web Search": "search",
    "Normalization": "search",
    "Gravatar": "search",
    "Phone Profiler": "search",
    "Email Profiler": "search",
    "Ahmia.fi": "darkweb",
    "Ahmia": "darkweb",
    "Torch": "darkweb",
    "Dark Web Forums": "darkweb",
    "Onion Paste Sites": "darkweb",
}

_CAT_COLOR = {
    "social": "#9878D4",
    "technical": "#5E8A5D",
    "breach": "#B54A5C",
    "search": "#C06E2A",
    "darkweb": "#DC143C",
    "other": "#9C9690",
}

_CONF_COLOR = {"high": "#3E9E46", "medium": "#D68D3A", "low": "#7A99B8"}

_BATCH_SUSPECT_COLORS = [
    "#7B68AE",
    "#C58C5A",
    "#97A396",
    "#C18991",
    "#E0AC73",
    "#BFAEDF",
    "#6DAA72",
    "#DC143C",
]


def _safe_dt(dt):
    try:
        return dt.strftime("%Y-%m-%d %H:%M") if dt else ""
    except Exception:
        return ""


def _is_dw_source(source_name: str) -> bool:
    """Check if a source name is a dark web source, using the same logic as dark_web_utils."""
    src = source_name.lower()
    return any(ds in src for ds in DARK_WEB_SOURCES)


def _build_graph_data(
    suspect, findings, corr_result, entities, suspect_color="#7B68AE", id_prefix=""
):
    nodes = []
    links = []
    node_id_set = set()

    sid_str = f"{id_prefix}suspect_root"

    # ── Tier 0: Suspect ──────────────────────────────────────────────────────
    nodes.append(
        {
            "id": sid_str,
            "tier": 0,
            "label": f"{suspect.input_type.upper()}\n{suspect.input_value}",
            "r": 34,
            "color": suspect_color,
            "category": "",
            "isDarkWeb": False,
            "detail": {
                "type": "suspect",
                "input_type": suspect.input_type,
                "input_value": suspect.input_value,
                "scan_date": _safe_dt(suspect.scan_date),
                "total_findings": len(findings),
            },
        }
    )
    node_id_set.add(sid_str)

    # ── Group findings by source ─────────────────────────────────────────────
    by_source = {}
    for f in findings:
        src = f.source_name or "Unknown"
        by_source.setdefault(src, []).append(f)

    # ── Tier 1: Platform nodes ───────────────────────────────────────────────
    for source, src_findings in sorted(by_source.items(), key=lambda x: -len(x[1])):
        if source == "Unknown":
            continue
        cat = _PLATFORM_CAT.get(source, "other")
        color = _CAT_COLOR[cat]
        is_dw = cat == "darkweb" or _is_dw_source(source)
        count = len(src_findings)
        r = min(34, max(20, 13 + (count**0.5) * 2))

        # Fix 3: drawn count = capped number of nodes actually rendered
        LIMIT = 8 if source == "Sherlock" else 12
        drawn_count = min(len([f for f in src_findings if f.value]), LIMIT)

        p_id = f"{id_prefix}src_{source}"
        nodes.append(
            {
                "id": p_id,
                "tier": 1,
                "label": source,
                "r": r,
                "color": color,
                "category": cat,
                "isDarkWeb": is_dw,
                "count": count,
                "detail": {
                    "type": "platform",
                    "source": source,
                    "category": cat,
                    "total": count,
                    "high": sum(1 for f in src_findings if f.confidence == "high"),
                    "medium": sum(1 for f in src_findings if f.confidence == "medium"),
                    "low": sum(1 for f in src_findings if f.confidence == "low"),
                    "drawn": drawn_count,
                },
            }
        )
        node_id_set.add(p_id)
        links.append(
            {
                "source": sid_str,
                "target": p_id,
                "type": "main",
                "color": "#8A8480",
                "width": 3.0,
                "dashed": False,
            }
        )

        # ── Tier 2: Finding nodes ────────────────────────────────────────────
        # Fix 1: include all confidence levels (low nodes now visible/filterable)
        visible = [f for f in src_findings if f.value]
        visible.sort(
            key=lambda f: (
                0 if f.confidence == "high" else 1 if f.confidence == "medium" else 2,
                f.id,
            )
        )
        for f in visible[:LIMIT]:
            fid = f"{id_prefix}f_{f.id}"
            if fid in node_id_set:
                continue
            conf = f.confidence or "low"
            f_dw = is_dark_web_finding(f)
            f_col = "#DC143C" if f_dw else _CONF_COLOR.get(conf, "#C0B8B0")
            fr = 14 if f_dw else (12 if conf == "high" else 11)
            extra = f.extra_json or {}
            label = (f.value or "")[:40]
            if len(f.value or "") > 40:
                label += "\u2026"
            nodes.append(
                {
                    "id": fid,
                    "tier": 2,
                    "label": label,
                    "r": fr,
                    "color": f_col,
                    "category": cat,
                    "confidence": conf,
                    "isDarkWeb": f_dw,
                    "parentId": p_id,
                    "detail": {
                        "type": "finding",
                        "finding_type": f.type or "",
                        "value": (f.value or "")[:500],
                        "source": source,
                        "source_url": f.source_url or "",
                        "confidence": conf,
                        "captured_at": _safe_dt(f.captured_at),
                        "extra": {k: str(v)[:200] for k, v in list(extra.items())[:10]},
                    },
                }
            )
            node_id_set.add(fid)
            links.append(
                {
                    "source": p_id,
                    "target": fid,
                    "type": "finding",
                    "color": color,
                    "width": 1.5,
                    "dashed": False,
                }
            )

    # ── Tier 3: Entity nodes ─────────────────────────────────────────────────
    ent_specs = [
        (entities.emails[:4], "email", "#C06E2A", 11, False),
        (entities.phones[:3], "phone", "#D68D3A", 11, False),
        (entities.ips[:3], "ip", "#5E8A5D", 11, False),
        (entities.domains[:3], "domain", "#9878D4", 11, False),
        (entities.onion_addresses[:3], "onion", "#DC143C", 12, True),
    ]
    for items, etype, color, r, is_dw in ent_specs:
        for val in items:
            # Fix 5: MD5 hash for collision-free entity IDs
            safe_val = hashlib.md5(val.encode("utf-8", errors="replace")).hexdigest()[:12]
            eid = f"{id_prefix}ent_{etype}_{safe_val}"
            if eid in node_id_set:
                continue
            label = val[:28] + ("\u2026" if len(val) > 28 else "")
            nodes.append(
                {
                    "id": eid,
                    "tier": 3,
                    "label": label,
                    "r": r,
                    "color": color,
                    "entityType": etype,
                    "isDarkWeb": is_dw,
                    "category": "",
                    "detail": {"type": "entity", "entity_type": etype, "value": val},
                }
            )
            node_id_set.add(eid)
            links.append(
                {
                    "source": sid_str,
                    "target": eid,
                    "type": "entity",
                    "color": color,
                    "width": 1.5,
                    "dashed": True,
                }
            )

    # ── Correlation edges ────────────────────────────────────────────────────
    for corr in corr_result.get("correlations") or []:
        ctype = corr.get("type", "")
        conf = corr.get("confidence", 0.5)

        if ctype == "bio_match":
            s1 = f"{id_prefix}src_{corr.get('source1', '')}"
            s2 = f"{id_prefix}src_{corr.get('source2', '')}"
            if s1 in node_id_set and s2 in node_id_set:
                links.append(
                    {
                        "source": s1,
                        "target": s2,
                        "type": "correlation",
                        "correlation_type": "bio_match",
                        "label": f"Bio match ({int(conf * 100)}%)",
                        "color": "#7B68AE",
                        "width": 2.5,
                        "dashed": True,
                    }
                )

        elif ctype == "location_match":
            srcs = [
                f"{id_prefix}src_{s}"
                for s in (corr.get("sources") or [])
                if f"{id_prefix}src_{s}" in node_id_set
            ]
            for i, a in enumerate(srcs):
                for b in srcs[i + 1 :]:
                    links.append(
                        {
                            "source": a,
                            "target": b,
                            "type": "correlation",
                            "correlation_type": "location_match",
                            "label": f"Location: {str(corr.get('evidence', ''))[:30]}",
                            "color": "#C58C5A",
                            "width": 2,
                            "dashed": True,
                        }
                    )

        elif ctype == "username_match":
            evid = corr.get("evidence") or []
            if isinstance(evid, list):
                snodes = [
                    f"{id_prefix}src_{s}" for s in evid if f"{id_prefix}src_{s}" in node_id_set
                ]
                for i, a in enumerate(snodes):
                    for b in snodes[i + 1 :]:
                        links.append(
                            {
                                "source": a,
                                "target": b,
                                "type": "correlation",
                                "correlation_type": "username_match",
                                "label": "Username match",
                                "color": "#9878D4",
                                "width": 2.0,
                                "dashed": True,
                            }
                        )

    return nodes, links


def _build_stats(suspect, findings, entities, corr_result):
    sources = [f.source_name or "Unknown" for f in findings]
    types = [f.type or "" for f in findings]
    by_src = Counter(sources)
    dw_fs = [f for f in findings if is_dark_web_finding(f)]
    onions = []
    for f in dw_fs:
        a = extract_onion_address(f.value or "")
        if a and a not in onions:
            onions.append(a)
    return {
        "input_type": suspect.input_type,
        "input_value": suspect.input_value,
        "scan_date": _safe_dt(suspect.scan_date),
        "total": len(findings),
        "dark_web": len(dw_fs),
        "breaches": sum(1 for t in types if "data_breach" in t),
        "pastes": sum(1 for t in types if "paste" in t),
        "confidence": {
            "high": sum(1 for f in findings if f.confidence == "high"),
            "medium": sum(1 for f in findings if f.confidence == "medium"),
            "low": sum(1 for f in findings if f.confidence == "low"),
        },
        "by_source": [
            {
                "name": src,
                "count": cnt,
                "category": _PLATFORM_CAT.get(src, "other"),
                "isDarkWeb": _is_dw_source(src),
            }
            for src, cnt in sorted(by_src.items(), key=lambda x: -x[1])
            if src != "Unknown"
        ],
        "entities": {
            "emails": entities.emails[:4],  # Fix 2: match graph entity count
            "phones": entities.phones[:3],
            "ips": entities.ips[:3],
            "domains": entities.domains[:3],
            "onions": onions[:3],
        },
        "correlations_count": len(corr_result.get("correlations") or []),
    }


def _d3_file_url() -> str:
    """Return a file:// URL for d3.v7.min.js so it can be loaded as a separate
    resource by QWebEngineView (avoids embedding 280 KB inline on every open)."""
    if D3_PATH.exists():
        return D3_PATH.as_uri()
    return ""


# ── HTML template ─────────────────────────────────────────────────────────────
_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>OSINT Relationship Graph</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#E0DCD1;font-family:"Segoe UI",Consolas,monospace;color:#2A2A2A;overflow:hidden;height:100vh;display:flex;flex-direction:column}
#header{background:#7B68AE;color:white;padding:9px 14px;display:flex;align-items:center;gap:10px;flex-shrink:0;flex-wrap:wrap}
#header-title{font-size:14px;font-weight:900;letter-spacing:2px;white-space:nowrap}
#header-info{font-size:12px;color:rgba(255,255,255,.75);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:380px}
.spacer{flex:1}
.filter-chips{display:flex;gap:4px;flex-wrap:wrap}
.chip{padding:3px 9px;border-radius:11px;font-size:12px;font-weight:700;cursor:pointer;border:1.5px solid rgba(255,255,255,.3);color:white;background:rgba(255,255,255,.15);transition:all .2s;user-select:none}
.chip:hover{background:rgba(255,255,255,.3)}
.chip.inactive{opacity:.3;text-decoration:line-through}
.chip.active{background:rgba(255,255,255,.35);border-color:rgba(255,255,255,.7)}
.resize-handle{width:4px;flex-shrink:0;background:transparent;cursor:col-resize;transition:background .15s;position:relative;z-index:5}
.resize-handle:hover,.resize-handle.dragging{background:#7B68AE}
#conf-sel{background:rgba(255,255,255,.15);color:white;border:1.5px solid rgba(255,255,255,.3);border-radius:7px;padding:3px 7px;font-size:12px;font-weight:700;cursor:pointer}
#conf-sel option{background:#7B68AE;color:white}
#main{display:flex;flex:1;overflow:hidden;min-height:0}
#sidebar{width:225px;flex-shrink:0;background:#F5F4F0;border-right:1px solid #C5C0B5;overflow-y:auto;padding:11px;display:flex;flex-direction:column;gap:10px}
.sec-title{font-size:11px;font-weight:900;letter-spacing:2px;color:#606060;text-transform:uppercase;margin-bottom:5px}
.stat-grid{display:grid;grid-template-columns:1fr 1fr;gap:5px}
.stat-chip{background:#E0DCD1;border-radius:7px;padding:7px 6px;text-align:center}
.stat-chip .sn{font-size:22px;font-weight:900;line-height:1;color:#2A2A2A}
.stat-chip .sl{font-size:10px;font-weight:700;color:#606060;letter-spacing:1px;text-transform:uppercase;margin-top:2px}
.stat-chip.rc .sn{color:#DC143C}
.stat-chip.ac .sn{color:#C58C5A}
.pb-item{display:flex;align-items:center;gap:5px;margin-bottom:4px}
.pb-name{font-size:12px;font-weight:700;color:#2A2A2A;width:72px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pb-bg{flex:1;height:5px;background:#D5D0C8;border-radius:3px;overflow:hidden}
.pb-fill{height:100%;border-radius:3px;transition:width .8s ease}
.pb-cnt{font-size:11px;font-weight:700;color:#606060;width:20px;text-align:right}
.conf-row{display:flex;align-items:center;gap:5px;margin-bottom:3px;font-size:12px}
.cdot{width:8px;height:8px;border-radius:50%;flex-shrink:0}
.ent-lbl{font-size:10px;font-weight:900;letter-spacing:1px;color:#606060;text-transform:uppercase;margin-top:4px;margin-bottom:1px}
.ent-val{font-size:11px;color:#2A2A2A;font-family:Consolas,monospace;padding:1px 0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dw-alert{background:linear-gradient(135deg,#2a0000,#1a0000);border-left:3px solid #DC143C;border-radius:6px;padding:8px 9px;animation:glowRed 3s infinite}
.dw-alert-t{color:#DC143C;font-size:11px;font-weight:900;letter-spacing:1px}
.dw-alert-b{color:rgba(255,255,255,.8);font-size:11px;margin-top:3px}
@keyframes glowRed{0%,100%{box-shadow:0 0 8px rgba(220,20,60,.3)}50%{box-shadow:0 0 18px rgba(220,20,60,.65)}}
#canvas{flex:1;position:relative;overflow:hidden;background:#E0DCD1}
#graph{display:block}
#controls{position:absolute;bottom:12px;right:12px;display:flex;flex-direction:column;gap:4px;z-index:10}
.ctrl-btn{width:30px;height:30px;background:#F5F4F0;border:1.5px solid #C5C0B5;border-radius:6px;display:flex;align-items:center;justify-content:center;cursor:pointer;font-size:16px;font-weight:900;color:#2A2A2A;transition:background .15s;user-select:none}
.ctrl-btn:hover{background:#D5D0C8}
#node-info{position:absolute;bottom:12px;left:50%;transform:translateX(-50%);background:rgba(245,244,240,.9);border:1px solid #C5C0B5;border-radius:7px;padding:4px 11px;font-size:12px;color:#606060;pointer-events:none;white-space:nowrap}
#detail-panel{width:0;flex-shrink:0;background:#F5F4F0;border-left:1px solid #C5C0B5;overflow:hidden;transition:width .28s ease-out;display:flex;flex-direction:column}
#detail-panel.open{width:265px}
#detail-inner{width:100%;padding:13px;overflow-y:auto;flex:1}
.det-close{cursor:pointer;float:right;color:#606060;font-size:18px;line-height:1}
.det-close:hover{color:#2A2A2A}
.det-badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:900;letter-spacing:1px;text-transform:uppercase;margin-bottom:8px}
.det-val{font-family:Consolas,monospace;font-size:13px;color:#2A2A2A;word-break:break-all;background:#E0DCD1;border-radius:6px 6px 6px 2px;padding:7px;margin:5px 0;max-height:420px;min-height:64px;overflow-y:auto;white-space:pre-wrap;resize:vertical;box-shadow:2px 2px 0 0 #A09890 inset}
.det-row{display:flex;gap:5px;margin-bottom:4px;font-size:12px}
.det-key{font-weight:700;color:#606060;min-width:64px;flex-shrink:0}
.det-v{color:#2A2A2A;word-break:break-all}
.det-url{font-size:11px;color:#7B68AE;word-break:break-all;font-family:Consolas,monospace}
.copy-btn{background:#7B68AE;color:white;border:none;border-radius:4px;padding:2px 8px;font-size:10px;font-weight:700;cursor:pointer;margin-top:3px;letter-spacing:.5px}
.copy-btn:hover{background:#9888CE}
.cbadge{display:inline-block;padding:2px 7px;border-radius:9px;font-size:11px;font-weight:900}
.ext-tbl{width:100%;border-collapse:collapse;font-size:11px;margin-top:5px}
.ext-tbl td{padding:2px 4px;border-bottom:1px solid #D5D0C8;word-break:break-all}
.ext-tbl td:first-child{font-weight:700;color:#606060;width:38%;white-space:nowrap}
#legend{background:#F5F4F0;border-top:1px solid #C5C0B5;padding:5px 14px;display:flex;align-items:center;gap:14px;flex-shrink:0;flex-wrap:wrap}
.leg-item{display:flex;align-items:center;gap:4px;font-size:11px;color:#606060;font-weight:700}
.leg-circle{width:11px;height:11px;border-radius:50%;flex-shrink:0}
.leg-diamond{width:9px;height:9px;transform:rotate(45deg);flex-shrink:0}
.leg-dash{width:18px;height:0;border-top:2px dashed;flex-shrink:0}
.node{cursor:pointer}
.node:hover circle{filter:brightness(1.18)}
.node:hover rect{filter:brightness(1.18)}
.link{fill:none}
.marching{stroke-dasharray:7 3;animation:march .75s linear infinite}
@keyframes march{to{stroke-dashoffset:-10}}
.suspect-node circle{animation:suspPulse 2.5s ease-in-out infinite}
@keyframes suspPulse{0%,100%{filter:drop-shadow(0 0 4px rgba(123,104,174,.5))}50%{filter:drop-shadow(0 0 13px rgba(123,104,174,.9))}}
.dw-node circle,.dw-node rect{animation:dwPulse 2s ease-in-out infinite}
@keyframes dwPulse{0%,100%{filter:drop-shadow(0 0 4px rgba(220,20,60,.4))}50%{filter:drop-shadow(0 0 14px rgba(220,20,60,.85))}}
#tooltip{position:fixed;background:rgba(42,42,42,.92);color:white;font-size:12px;padding:5px 9px;border-radius:5px;pointer-events:none;opacity:0;transition:opacity .12s;z-index:200;max-width:190px;word-break:break-word}
::-webkit-scrollbar{width:4px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:#C5C0B5;border-radius:2px}
</style>
</head>
<body>
<div id="header">
  <span id="header-title">&#9889; OSINT GRAPH</span>
  <span id="header-info"></span>
  <div class="spacer"></div>
  <div class="filter-chips" id="filter-chips">
    <div class="chip" data-cat="all">All</div>
    <div class="chip" data-cat="social">Social</div>
    <div class="chip" data-cat="technical">Technical</div>
    <div class="chip" data-cat="breach">Breach</div>
    <div class="chip" data-cat="search">Search</div>
    <div class="chip" data-cat="darkweb">Dark Web</div>
    <div class="chip" data-cat="other">Other</div>
  </div>
  <select id="conf-sel">
    <option value="all">All Confidence</option>
    <option value="highmed" selected>High + Medium</option>
    <option value="high">High Only</option>
  </select>
</div>
<div id="main">
  <div id="sidebar">
    <div><div class="sec-title">Summary</div><div class="stat-grid" id="stat-grid"></div></div>
    <div><div class="sec-title">By Platform</div><div id="pbars"></div></div>
    <div><div class="sec-title">Confidence</div><div id="conf-bd"></div></div>
    <div id="ent-sec" style="display:none"><div class="sec-title">Extracted Entities</div><div id="ent-list"></div></div>
    <div id="dw-sec" style="display:none"></div>
  </div>
  <div class="resize-handle" id="rh-sidebar"></div>
  <div id="canvas">
    <svg id="graph"></svg>
    <div id="controls">
      <div class="ctrl-btn" id="btn-in" title="Zoom In">+</div>
      <div class="ctrl-btn" id="btn-out" title="Zoom Out">&#8722;</div>
      <div class="ctrl-btn" id="btn-fit" title="Fit" style="font-size:11px">&#8962;</div>
    </div>
    <div id="node-info">Click a node for details</div>
  </div>
  <div class="resize-handle" id="rh-detail" style="display:none"></div>
  <div id="detail-panel"><div id="detail-inner"></div></div>
</div>
<div id="legend">
  <div class="leg-item"><div class="leg-circle" style="background:#7B68AE"></div>Suspect</div>
  <div class="leg-item"><div class="leg-circle" style="background:#BFAEDF"></div>Social</div>
  <div class="leg-item"><div class="leg-circle" style="background:#97A396"></div>Technical</div>
  <div class="leg-item"><div class="leg-circle" style="background:#C18991"></div>Breach</div>
  <div class="leg-item"><div class="leg-circle" style="background:#C58C5A"></div>Search</div>
  <div class="leg-item"><div class="leg-circle" style="background:#DC143C"></div>Dark Web</div>
  <div class="leg-item"><div class="leg-diamond" style="background:#C58C5A"></div>Email</div>
  <div class="leg-item"><div class="leg-diamond" style="background:#E0AC73"></div>Phone</div>
  <div class="leg-item"><div class="leg-diamond" style="background:#97A396"></div>IP/Domain</div>
  <div class="leg-item"><div class="leg-dash" style="border-color:#7B68AE"></div>Correlation</div>
  <div class="leg-item"><div class="leg-circle" style="background:#6DAA72"></div>High Conf</div>
  <div class="leg-item"><div class="leg-circle" style="background:#E0AC73"></div>Med Conf</div>
  <div class="leg-item"><div class="leg-circle" style="background:#7A99B8"></div>Low Conf</div>
</div>
<div id="tooltip"></div>
<script src="/*OSINT_D3_PATH_9F2B7A*/"></script>
<script>
const GRAPH_DATA = null/*OSINT_GRAPH_9F2B7A*/;
const STATS_DATA = null/*OSINT_STATS_9F2B7A*/;

function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}

// ── Sidebar ───────────────────────────────────────────────────────────────────
(function(){
  const s = STATS_DATA;
  document.getElementById('header-info').textContent =
    (s.input_type||'').toUpperCase()+': '+s.input_value+
    '  \u00B7  '+s.total+' findings  \u00B7  '+s.scan_date;

  const grid = document.getElementById('stat-grid');
  [{n:s.total,l:'Findings',c:''},{n:s.by_source.length,l:'Platforms',c:''},
   {n:s.breaches,l:'Breaches',c:s.breaches>0?'rc':''},{n:s.dark_web,l:'Dark Web',c:s.dark_web>0?'rc':''},
   {n:s.pastes,l:'Pastes',c:s.pastes>0?'ac':''},{n:s.correlations_count,l:'Correlations',c:''}
  ].forEach(o=>{
    const d=document.createElement('div');
    d.className='stat-chip'+(o.c?' '+o.c:'');
    d.innerHTML='<div class="sn" style="opacity:0" data-t="'+o.n+'">0</div><div class="sl">'+o.l+'</div>';
    grid.appendChild(d);
  });
  setTimeout(()=>{
    grid.querySelectorAll('.sn').forEach(el=>{
      const t=parseInt(el.dataset.t,10);let c=0;
      el.style.opacity='1';
      const st=Math.max(1,Math.ceil(t/20));
      const iv=setInterval(()=>{c=Math.min(c+st,t);el.textContent=c;if(c>=t)clearInterval(iv);},25);
    });
  },300);

  const pbars=document.getElementById('pbars');
  const CAT_COL={social:'#9878D4',technical:'#5E8A5D',breach:'#B54A5C',search:'#C06E2A',darkweb:'#DC143C',other:'#9C9690'};
  const mx=(s.by_source[0]||{count:1}).count;
  const pbarParts=[];
  s.by_source.slice(0,10).forEach(p=>{
    const pct=Math.round(p.count/mx*100);
    const col=p.isDarkWeb?'#DC143C':(CAT_COL[p.category]||'#C5C0B5');
    pbarParts.push(`<div class="pb-item"><div class="pb-name" title="${esc(p.name)}">${esc(p.name)}</div>`+
      `<div class="pb-bg"><div class="pb-fill" style="width:0%;background:${col}" data-p="${pct}"></div></div>`+
      `<div class="pb-cnt">${p.count}</div></div>`);
  });
  pbars.innerHTML=pbarParts.join('');
  setTimeout(()=>{pbars.querySelectorAll('.pb-fill').forEach(el=>el.style.width=el.dataset.p+'%');},400);

  const cbd=document.getElementById('conf-bd');
  const cbdParts=[];
  [{l:'High',v:s.confidence.high,c:'#6DAA72'},{l:'Medium',v:s.confidence.medium,c:'#E0AC73'},
   {l:'Low',v:s.confidence.low,c:'#C0B8B0'}].forEach(o=>{
    cbdParts.push(`<div class="conf-row"><div class="cdot" style="background:${o.c}"></div>`+
      `<div style="flex:1;font-size:12px;font-weight:700">${o.l}</div>`+
      `<div style="font-size:12px;color:#606060">${o.v}</div></div>`);
  });
  cbd.innerHTML=cbdParts.join('');

  const ent=s.entities;
  const hasEnt=ent.emails.length||ent.phones.length||ent.ips.length||ent.domains.length||ent.onions.length;
  if(hasEnt){
    document.getElementById('ent-sec').style.display='block';
    const el=document.getElementById('ent-list');
    const addG=(items,lbl,col)=>{
      if(!items.length)return;
      const parts=[`<div class="ent-lbl" style="color:${col}">${lbl}</div>`];
      items.forEach(v=>{parts.push(`<div class="ent-val" title="${esc(v)}">${esc(v)}</div>`);});
      el.innerHTML+=parts.join('');
    };
    addG(ent.emails,'Emails','#C58C5A');addG(ent.phones,'Phones','#E0AC73');
    addG(ent.ips,'IP Addresses','#97A396');addG(ent.domains,'Domains','#BFAEDF');
    addG(ent.onions,'.onion','#DC143C');
  }
  if(s.dark_web>0){
    const dw=document.getElementById('dw-sec');dw.style.display='block';
    dw.innerHTML=`<div class="dw-alert"><div class="dw-alert-t">&#9888; DARK WEB ACTIVITY</div>`+
      `<div class="dw-alert-b">${s.dark_web} mention${s.dark_web>1?'s':''} detected</div>`+
      (ent.onions.length?`<div class="dw-alert-b" style="margin-top:3px;font-family:Consolas;font-size:10px">${ent.onions.map(esc).join('<br>')}</div>`:'')+
      `</div>`;
  }
})();

// ── Graph ──────────────────────────────────────────────────────────────────────
(function(){
  const nodes=GRAPH_DATA.nodes.map(d=>Object.assign({},d));
  const links=GRAPH_DATA.links.map(d=>Object.assign({},d));

  const canvasEl=document.getElementById('canvas');
  const tooltip=document.getElementById('tooltip');
  const detPanel=document.getElementById('detail-panel');
  const detInner=document.getElementById('detail-inner');

  let W=canvasEl.clientWidth||900;
  let H=canvasEl.clientHeight||600;
  let cx=W/2, cy=H/2;

  const suspNode=nodes.find(n=>n.tier===0);
  if(suspNode){suspNode.fx=cx;suspNode.fy=cy;}

  const svg=d3.select('#graph').attr('width',W).attr('height',H);

  const defs=svg.append('defs');
  const rg=defs.append('radialGradient').attr('id','susp-grad');
  rg.append('stop').attr('offset','0%').attr('stop-color','#9888CE');
  rg.append('stop').attr('offset','100%').attr('stop-color','#7B68AE');
  defs.append('filter').attr('id','sglow')
    .html('<feGaussianBlur stdDeviation="5" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>');
  defs.append('filter').attr('id','dglow')
    .html('<feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>');

  const zoomBeh=d3.zoom().scaleExtent([0.1,5])
    .on('zoom',e=>zoomG.attr('transform',e.transform));
  svg.call(zoomBeh).on('dblclick.zoom',null);

  const zoomG=svg.append('g');
  const linkG=zoomG.append('g');
  const nodeG2=zoomG.append('g');

  // Lookup maps for cluster forces (built once, O(1) access per tick)
  const _nodeMap=new Map(nodes.map(n=>[n.id,n]));
  const _tier2=nodes.filter(n=>n.tier===2);

  // Force simulation
  const sim=d3.forceSimulation(nodes)
    .force('link',d3.forceLink(links).id(d=>d.id)
      .distance(d=>d.type==='main'?220:d.type==='finding'?176:d.type==='entity'?400:130)
      .strength(d=>d.type==='main'?0.35:d.type==='finding'?0.92:d.type==='entity'?0.25:0.05))
    .force('rp',d3.forceRadial(260,cx,cy).strength(d=>d.tier===1?0.85:0))
    .force('re',d3.forceRadial(440,cx,cy).strength(d=>d.tier===3?0.65:0))
    .force('charge',d3.forceManyBody().strength(d=>d.tier===0?-500:d.tier===1?-380:-28))
    .force('collide',d3.forceCollide(d=>(d.r||8)+(d.tier===1?16:d.tier===2?5:9)).strength(0.92))
    .force('cluster',(function(){
      // Pull each tier-2 node toward its parent platform node — keeps children tightly orbiting their parent
      function force(alpha){
        _tier2.forEach(d=>{
          const p=_nodeMap.get(d.parentId);
          if(!p)return;
          d.vx+=(p.x-d.x)*0.11*alpha;
          d.vy+=(p.y-d.y)*0.11*alpha;
        });
      }
      return force;
    })())
    .force('sep',(function(){
      // Inverse-square repulsion between tier-2 nodes of DIFFERENT parent clusters
      // Keeps clusters spatially separated without affecting nodes within the same cluster
      function force(alpha){
        for(let i=0;i<_tier2.length;i++){
          const a=_tier2[i];
          for(let j=i+1;j<_tier2.length;j++){
            const b=_tier2[j];
            if(a.parentId===b.parentId)continue;
            const dx=b.x-a.x, dy=b.y-a.y;
            const d2=Math.max(dx*dx+dy*dy,1);
            const f=125*alpha/d2;
            a.vx-=dx*f; a.vy-=dy*f;
            b.vx+=dx*f; b.vy+=dy*f;
          }
        }
      }
      return force;
    })())
    .stop();

  // Pre-stabilise — extra ticks so cluster forces converge fully before render
  for(let i=0;i<520;i++) sim.tick();

  // Draw links
  const linkSel=linkG.selectAll('.link').data(links).enter().append('line')
    .attr('class',d=>'link'+(d.dashed?' marching':''))
    .attr('stroke',d=>d.color||'#C5C0B5')
    .attr('stroke-width',d=>d.width||1.5)
    .attr('stroke-dasharray',d=>d.dashed?'7 3':null)
    .attr('opacity',0)
    .attr('x1',d=>d.source.x||cx).attr('y1',d=>d.source.y||cy)
    .attr('x2',d=>d.target.x||cx).attr('y2',d=>d.target.y||cy);

  // Tooltip text formatter — must be declared before nodesSel chain
  function tipText(d){
    const det=d.detail||{};
    if(d.tier===0){
      return (det.input_type||'').toUpperCase()+': '+(det.input_value||'');
    }
    if(d.tier===1){
      const cnt=d.count||det.total||0;
      return (det.source||d.label||'')+(cnt?' \u00B7 '+cnt+' finding'+(cnt!==1?'s':''):'');
    }
    if(d.tier===2){
      const val=String(det.value||d.label||'');
      const ft=det.finding_type||'';
      const src=det.source||'';
      if(ft==='github_repo'){
        const lines=val.split('\n');
        return 'Repo: '+(lines[0]||val).substring(0,60);
      }
      const nameM=val.match(/Name:\s*([^\n]+)/i);
      const accM=val.match(/Account found:\s*([^\n]+)/i);
      const prefix=src?src+' \u00B7 ':'';
      if(nameM) return prefix+(nameM[1]||'').trim().substring(0,50);
      if(accM)  return prefix+(accM[1]||'').trim().substring(0,50);
      return (val.split('\n').find(l=>l.trim())||val).substring(0,60);
    }
    if(d.tier===3){
      const etype=(d.entityType||det.entity_type||'').replace(/\b\w/g,c=>c.toUpperCase());
      return etype+': '+(det.value||d.label||'');
    }
    return (d.label||'').replace(/\n/g,' ');
  }

  // Draw nodes
  const nodesSel=nodeG2.selectAll('.node').data(nodes).enter().append('g')
    .attr('class',d=>'node'+(d.tier===0?' suspect-node':'')+(d.isDarkWeb?' dw-node':''))
    .attr('data-tier',d=>d.tier)
    .attr('data-cat',d=>d.category||'')
    .attr('transform',d=>d.tier===0?`translate(${d.x||cx},${d.y||cy}) scale(0)`:`translate(${cx},${cy}) scale(0)`)
    .attr('opacity',d=>d.tier===0?1:0)
    .style('cursor','pointer')
    .call(d3.drag()
      .on('start',(ev,d)=>{if(!ev.active)sim.alphaTarget(0.15).restart();d.fx=d.x;d.fy=d.y;})
      .on('drag',(ev,d)=>{d.fx=ev.x;d.fy=ev.y;})
      .on('end',(ev,d)=>{if(!ev.active)sim.alphaTarget(0);if(d.tier!==0){d.fx=null;d.fy=null;}}))
    .on('mouseenter',function(ev,d){
      const lbl=tipText(d);
      tooltip.textContent=lbl;tooltip.style.opacity='1';
      const tw=Math.min(tooltip.scrollWidth+2,190);
      const left=Math.min(ev.clientX+13,window.innerWidth-tw-8);
      const top=Math.max(ev.clientY-30,8);
      tooltip.style.left=left+'px';tooltip.style.top=top+'px';
    })
    .on('mousemove',ev=>{
      const tw=Math.min(tooltip.scrollWidth+2,190);
      const left=Math.min(ev.clientX+13,window.innerWidth-tw-8);
      const top=Math.max(ev.clientY-30,8);
      tooltip.style.left=left+'px';tooltip.style.top=top+'px';
    })
    .on('mouseleave',()=>{tooltip.style.opacity='0';})
    .on('click',(ev,d)=>{ev.stopPropagation();showDetail(d);});

  // Circles (tier 0,1,2)
  nodesSel.filter(d=>d.tier!==3).append('circle')
    .attr('r',d=>d.r||8)
    .attr('fill',d=>d.tier===0?'url(#susp-grad)':d.color||'#999')
    .attr('stroke',d=>d.tier===0?'rgba(255,255,255,.9)':d.tier===1?'rgba(255,255,255,.85)':'rgba(255,255,255,.65)')
    .attr('stroke-width',d=>d.tier===0?3:d.tier===1?1.5:1)
    .attr('filter',d=>d.tier===0?'url(#sglow)':d.isDarkWeb?'url(#dglow)':null);

  // Count badge on platform nodes
  const t1=nodesSel.filter(d=>d.tier===1&&d.count>0);
  t1.append('circle')
    .attr('cx',d=>(d.r||15)*.72).attr('cy',d=>-(d.r||15)*.72).attr('r',8.5)
    .attr('fill',d=>d.isDarkWeb?'#8B0000':'#2A2A2A')
    .attr('stroke','#F5F4F0').attr('stroke-width',1.5);
  t1.append('text')
    .attr('x',d=>(d.r||15)*.72).attr('y',d=>-(d.r||15)*.72+3.5)
    .attr('text-anchor','middle').attr('fill','white')
    .attr('font-size','10px').attr('font-weight','900').attr('pointer-events','none')
    .text(d=>d.count>99?'99+':d.count);

  // Diamonds (tier 3 entities)
  nodesSel.filter(d=>d.tier===3).append('rect')
    .attr('width',d=>(d.r||12)*1.65).attr('height',d=>(d.r||12)*1.65)
    .attr('x',d=>-(d.r||12)*.825).attr('y',d=>-(d.r||12)*.825)
    .attr('transform','rotate(45)')
    .attr('fill',d=>d.color||'#C5C0B5')
    .attr('stroke','rgba(255,255,255,.6)').attr('stroke-width',1.5)
    .attr('filter',d=>d.isDarkWeb?'url(#dglow)':null);

  // Labels (tier 0 and 1 only)
  nodesSel.filter(d=>d.tier<=1).append('text')
    .attr('text-anchor','middle')
    .attr('fill',d=>d.tier===0?'#1A1A1A':'#111111')
    .attr('stroke','#111111')
    .attr('stroke-width','0.5px')
    .attr('paint-order','stroke fill')
    .attr('font-size',d=>d.tier===0?'14px':'13px')
    .attr('font-weight','900')
    .attr('font-family','Consolas,monospace')
    .attr('pointer-events','none')
    .each(function(d){
      const parts=(d.label||'').split('\n');
      const baseY=d.tier===0?(d.r||34)+15:(d.r||15)+13;
      if(parts.length===1){
        d3.select(this).attr('dy',baseY).text(parts[0]);
      } else {
        parts.forEach((p,i)=>{
          d3.select(this).append('tspan')
            .attr('x',0).attr('dy',i===0?baseY:'1.2em').text(p);
        });
      }
    });

  // ── Entrance animation — arc sweep into orbit ───────────────────────────────
  // Each node sweeps ~126° along its orbital arc to land at its final position.
  // Central node (tier-0) just scales up in place — it has no arc to travel.
  const _sweep=Math.PI*0.7;
  function animIn(tier,delay,stagger){
    nodesSel.filter(d=>d.tier===tier).each(function(d,i){
      if(d.tier===0){
        d3.select(this).transition('entrance').delay(delay).duration(520)
          .ease(d3.easeBackOut.overshoot(1.15))
          .attr('transform',`translate(${d.x},${d.y}) scale(1)`)
          .attr('opacity',1);
        return;
      }
      const dx=d.x-cx, dy=d.y-cy;
      const r=Math.sqrt(dx*dx+dy*dy)||1;
      const thetaFinal=Math.atan2(dy,dx);
      const thetaStart=thetaFinal-_sweep;
      d3.select(this).transition('entrance').delay(delay+i*stagger).duration(640)
        .ease(d3.easeLinear)
        .attrTween('transform',function(){
          return function(t){
            const theta=thetaStart+_sweep*t;
            const x=cx+r*Math.cos(theta);
            const y=cy+r*Math.sin(theta);
            const sc=Math.max(0,d3.easeBackOut.overshoot(1.1)(t));
            return `translate(${x},${y}) scale(${sc})`;
          };
        })
        .attr('opacity',1);
    });
  }
  animIn(0,180,0);animIn(1,520,55);animIn(2,1080,27);animIn(3,1650,42);
  // Fade links in after tier-1 nodes appear (staggered with tier-1 onset)
  linkSel.transition('entrance').delay(600).duration(500).attr('opacity',0.9);

  // Dynamic timing so sim start never overlaps entrance animation
  const tier3Cnt=nodes.filter(n=>n.tier===3).length;
  const animDone=1650+tier3Cnt*42+480+250;

  // After entrance: live sim + re-apply filter (animIn overrides opacity to 1)
  setTimeout(()=>{
    sim.alpha(0.06).restart();
    sim.on('tick',()=>{
      linkSel.attr('x1',d=>d.source.x).attr('y1',d=>d.source.y)
             .attr('x2',d=>d.target.x).attr('y2',d=>d.target.y);
      nodesSel.attr('transform',d=>`translate(${d.x},${d.y}) scale(1)`);
    });
    applyFilters();
  },animDone);

  // ── Zoom controls ─────────────────────────────────────────────────────────
  function fitGraph(){
    const b=zoomG.node().getBBox();
    if(!b.width||!b.height)return;
    const pad=50,sc=Math.min((W-pad*2)/b.width,(H-pad*2)/b.height,1.4);
    const tx=W/2-sc*(b.x+b.width/2), ty=H/2-sc*(b.y+b.height/2);
    svg.transition().duration(620).call(zoomBeh.transform,d3.zoomIdentity.translate(tx,ty).scale(sc));
  }
  document.getElementById('btn-in').onclick=()=>svg.transition().duration(240).call(zoomBeh.scaleBy,1.4);
  document.getElementById('btn-out').onclick=()=>svg.transition().duration(240).call(zoomBeh.scaleBy,0.72);
  document.getElementById('btn-fit').onclick=fitGraph;
  setTimeout(fitGraph,animDone+100);

  // ── Resize ───────────────────────────────────────────────────────────────
  let _resizeTmr;
  new ResizeObserver(()=>{
    W=canvasEl.clientWidth;H=canvasEl.clientHeight;cx=W/2;cy=H/2;
    svg.attr('width',W).attr('height',H);
    if(suspNode){suspNode.fx=cx;suspNode.fy=cy;}
    clearTimeout(_resizeTmr);
    _resizeTmr=setTimeout(fitGraph,200);
  }).observe(canvasEl);

  // ── Filters ──────────────────────────────────────────────────────────────
  svg.on('click',()=>detPanel.classList.remove('open'));

  document.querySelectorAll('.chip').forEach(chip=>{
    chip.addEventListener('click',()=>{
      const cat=chip.dataset.cat;
      if(cat==='all'){
        // Always unconditionally activate all chips
        document.querySelectorAll('.chip:not([data-cat="all"])').forEach(c=>c.classList.remove('inactive'));
      } else {
        chip.classList.toggle('inactive');
      }
      applyFilters();
      updateChipActive();
    });
  });

  function applyFilters(){
    const hidden=new Set();
    document.querySelectorAll('.chip:not([data-cat="all"]).inactive').forEach(c=>hidden.add(c.dataset.cat));
    const cf=document.getElementById('conf-sel').value;
    nodesSel.transition().duration(280).attr('opacity',d=>{
      if(d.tier===0)return 1;
      if(hidden.has(d.category||''))return 0.06;
      if(d.tier===2){
        if(cf==='high'&&d.confidence!=='high')return 0.06;
        if(cf==='highmed'&&d.confidence==='low')return 0.06;
      }
      return 1;
    });
    linkSel.transition().duration(280).attr('opacity',d=>{
      const sn=typeof d.source==='object'?d.source:nodes.find(n=>n.id===d.source);
      const tn=typeof d.target==='object'?d.target:nodes.find(n=>n.id===d.target);
      if(hidden.has((sn&&sn.category)||'')||hidden.has((tn&&tn.category)||''))return 0.04;
      for(const end of [sn,tn]){
        if(end&&end.tier===2){
          if(cf==='high'&&end.confidence!=='high')return 0.04;
          if(cf==='highmed'&&end.confidence==='low')return 0.04;
        }
      }
      return 0.85;
    });
    updateNodeInfo();
  }
  document.getElementById('conf-sel').addEventListener('change',applyFilters);

  // Set initial chip states — filters applied after entrance animation completes
  updateChipActive();

  function updateChipActive(){
    document.querySelectorAll('.chip:not([data-cat="all"])').forEach(c=>c.classList.toggle('active',!c.classList.contains('inactive')));
    const _allOn=![...document.querySelectorAll('.chip:not([data-cat="all"])')].some(c=>c.classList.contains('inactive'));
    document.querySelector('.chip[data-cat="all"]').classList.toggle('active',_allOn);
  }

  // ── Detail panel ──────────────────────────────────────────────────────────
  const _TYPE_LABELS={
    // Phone
    phone_country:'Country Code',phone_local:'Local Number',
    phone_international:'Intl Format',phone_e164:'E.164 Format',
    phone_carrier:'Carrier',phone_type:'Line Type',
    phone_region:'Region',phone_country_code:'Country',
    phone_timezone:'Timezone',phone_summary:'Phone Summary',
    phone_validity:'Validity',phone_report:'Phone Report',
    phone_social_hint:'Social Link',phone_web_mention:'Web Mention',
    phone_fraud_score:'Fraud Score',phone_voip:'VoIP Detection',
    phone_prepaid:'Prepaid',phone_active:'Active Status',
    phone_owner:'Owner Name',phone_leaked:'Data Leak',
    phone_hlr:'HLR Lookup',phone_lookup:'Phone Lookup',
    // IP
    ip_hostname:'Hostname',ip_city:'City',ip_region:'Region',
    ip_country:'Country',ip_org:'Organization / ISP',
    ip_timezone:'Timezone',ip_vpn_flag:'VPN Detected',
    ip_tor_flag:'Tor Exit Node',ip_abuse_score:'Abuse Score',
    ip_total_reports:'Abuse Reports',ip_last_reported:'Last Reported',
    open_port:'Open Port',vulnerability:'CVE',
    resolved_ip:'Resolved IP',
    // Web mentions
    email_web_mention:'Web Mention',ip_web_mention:'Web Mention',
    domain_web_mention:'Web Mention',username_web_mention:'Web Mention',
    // Username
    username_presence:'Profile Found',username_found:'Username Found',
    // Twitter
    twitter_display_name:'Display Name',twitter_bio:'Bio',
    twitter_location:'Location',twitter_joined:'Joined',
    twitter_followers:'Followers',twitter_tweet:'Tweet',
    twitter_profile:'Twitter Profile',
    // Reddit
    reddit_karma:'Total Karma',reddit_account_created:'Account Created',
    reddit_post:'Reddit Post',reddit_comment:'Reddit Comment',
    reddit_profile:'Reddit Profile',
    // GitHub
    github_name:'Name',github_bio:'Bio',github_location:'Location',
    github_public_repos:'Public Repos',github_followers:'Followers',
    github_following:'Following',github_company:'Company',
    github_blog:'Blog',github_email:'Email',
    github_twitter_username:'Twitter',github_account_created:'Account Created',
    github_html_url:'Profile URL',github_repo:'Repository',
    github_profile:'GitHub Profile',
    // Email
    data_breach:'Data Breach',email_mx:'MX Record',
    email_domain_age:'Domain Age',email_breach:'Email Breach',
    hibp_breach:'HIBP Breach',email_address:'Email Address',
    breach_record:'Breach Record',
    // Dark web
    dark_web_mention:'Dark Web Mention',paste_mention:'Paste Mention',
    paste_exposure:'Paste Exposure',
    // Social
    social_profile:'Social Profile',
    instagram_profile:'Instagram Profile',linkedin_profile:'LinkedIn Profile',
    twitch_profile:'Twitch Profile',snapchat_profile:'Snapchat Profile',
    // Infrastructure
    ip_geolocation:'IP Geolocation',whois_record:'WHOIS Record',
    dns_record:'DNS Record',
    // Sherlock
    sherlock_summary:'Sherlock Summary',
    // Image Recon
    image_metadata:'Image Metadata',image_exif_gps:'GPS Location',
    image_exif_device:'Camera / Device',image_exif_timestamp:'Date Captured',
    image_hash:'Perceptual Hash',image_reverse_match:'Reverse Match',
    image_visual_match:'Visual Match',image_exact_match:'Exact Match',
    image_image_source:'Image Source',image_knowledge_graph:'Knowledge Graph',
    image_web_entity:'Web Entity',image_web_page_match:'Web Page Match',
    image_full_image_match:'Full Image Match',
    image_best_guess_label:'Best Guess',image_face_detected:'Face Detected',
    image_landmark:'Landmark',image_detected_object:'Detected Object',
    image_image_label:'Image Label',image_safe_search_flag:'Safe Search',
    image_tineye_match:'TinEye Match',image_tineye_summary:'TinEye Summary',
    image_face_attribute:'Face Analysis',image_related:'Related Content',
    image_engine_error:'Engine Error',image_match:'Image Match',
    web_entity:'Web Entity',web_page_match:'Web Page Match',
    full_image_match:'Full Image Match',best_guess_label:'Best Guess',
    face_detected:'Face Detected',landmark:'Landmark',
    detected_object:'Detected Object',image_label:'Image Label',
    safe_search_flag:'Safe Search',
    tineye_match:'TinEye Match',tineye_summary:'TinEye Summary',
    knowledge_graph:'Knowledge Graph',visual_match:'Visual Match',
    exact_match:'Exact Match',image_source:'Image Source',
    site_match:'Site Match',similar:'Similar Image',
    browser_link:'Browser Link',
    ai_detection:'AI Detection',ai_detection_caveat:'AI Notice',
    ai_detection_signal:'AI Signal',
    ela_analysis:'ELA',ela_note:'ELA Note',
    ocr_text:'OCR Text',ocr_email:'OCR Email',
    ocr_url:'OCR URL',ocr_phone:'OCR Phone',
    stegano_analysis:'Stegano Analysis',stegano_alert:'Stegano Alert',
    geo_coordinates:'GPS Coordinates',geo_address:'Address',
    geo_place:'Place Name',geo_visual:'Visual Geo',
    geo_visual_alt:'Visual Geo (Alt)',
    face_match_result:'Face Match',face_match_positive:'Face Match +',
    face_match_negative:'Face Match -',
    // Correlation
    email_match:'Email Correlation',phone_match:'Phone Correlation',
    username_match:'Username Correlation',
    location_match:'Location Correlation',bio_match:'Bio Similarity',
  };
  function fmtType(t){
    return _TYPE_LABELS[t]||(t||'Finding').replace(/_/g,' ').replace(/\b\w/g,c=>c.toUpperCase());
  }

  function showDetail(d){
    const det=d.detail||{};
    const CAT_C={social:'#9878D4',technical:'#5E8A5D',breach:'#B54A5C',search:'#C06E2A',darkweb:'#DC143C',other:'#9C9690'};
    const CC={high:'#6DAA72',medium:'#E0AC73',low:'#C0B8B0'};
    const ENT_C={email:'#C58C5A',phone:'#E0AC73',ip:'#97A396',domain:'#BFAEDF',onion:'#DC143C'};
    let h=`<span class="det-close" onclick="document.getElementById('detail-panel').classList.remove('open')">&#10005;</span>`;
    if(det.type==='suspect'){
      h+=badge('#7B68AE','SUSPECT');
      h+=`<div class="det-val">${esc(det.input_type.toUpperCase()+': '+det.input_value)}</div>`;
      h+=row('Scan Date',det.scan_date||'\u2014');h+=row('Total Findings',det.total_findings||0);
    } else if(det.type==='platform'){
      h+=badge(CAT_C[det.category]||'#C5C0B5',(det.category||'').toUpperCase());
      h+=`<div class="det-val" style="font-size:16px;font-weight:900">${esc(det.source||d.label)}</div>`;
      h+=row('Total',det.total||0);h+=row('High',det.high||0);
      h+=row('Medium',det.medium||0);h+=row('Low',det.low||0);
      if(det.drawn!==undefined&&det.drawn<det.total){
        h+=row('Shown in graph',det.drawn+' of '+det.total+' (capped)');
      }
    } else if(det.type==='finding'){
      h+=badge('#E0DCD1',fmtType(det.finding_type),true);
      h+=`<div class="det-val">${esc(det.value||'\u2014')}</div>`;
      h+=row('Source',det.source||'\u2014');
      h+=`<div class="det-row"><div class="det-key">Confidence</div><div><span class="cbadge" style="background:${CC[det.confidence]||'#C0B8B0'};color:white">${det.confidence||'\u2014'}</span></div></div>`;
      if(det.captured_at)h+=row('Captured',det.captured_at);
      if(det.source_url){const _eu=esc(det.source_url);h+=`<div class="det-row"><div class="det-key">URL</div><div style="flex:1;min-width:0"><div class="det-url"><a href="${_eu}" onclick="window.location.href=this.href;return false;" style="color:#7B68AE;cursor:pointer;text-decoration:underline">${_eu}</a></div><button class="copy-btn" data-url="${_eu}" onclick="(function(btn){var t=document.createElement('textarea');t.value=btn.dataset.url;t.style.cssText='position:fixed;opacity:0;pointer-events:none';document.body.appendChild(t);t.select();try{document.execCommand('copy');btn.textContent='Copied \u2713';}catch(e){btn.textContent='Copy failed';}document.body.removeChild(t);setTimeout(()=>btn.textContent='Copy URL',1600);})(this)">Copy URL</button></div></div>`;};
      if(det.extra&&Object.keys(det.extra).length){
        const valStr=String(det.value||'');
        const _SKIP=new Set(['none','null','undefined','false','true','n/a','']);
        const filtered=Object.entries(det.extra).filter(([k,v])=>{
          const vs=String(v);
          if(_SKIP.has(vs.toLowerCase()))return false;
          const kl=k.toLowerCase();
          // Skip html_url/url keys when value matches the already-shown source URL
          if((kl==='html_url'||kl==='url')&&vs===det.source_url)return false;
          return valStr.indexOf(vs.substring(0,Math.min(vs.length,30)))===-1;
        });
        if(filtered.length){
          h+='<table class="ext-tbl">';
          filtered.forEach(([k,v])=>{h+=`<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`;});
          h+='</table>';
        }
      }
    } else if(det.type==='entity'){
      h+=badge(ENT_C[det.entity_type]||'#C5C0B5',(det.entity_type||'ENTITY').toUpperCase());
      h+=`<div class="det-val">${esc(det.value||'\u2014')}</div>`;
      h+=row('Type',(det.entity_type||'\u2014').replace(/\b\w/g,c=>c.toUpperCase()));
    }
    detInner.innerHTML=h;
    detPanel.classList.add('open');
  }

  function badge(bg,txt,light){const col=light?'#2A2A2A':'white';return `<div class="det-badge" style="background:${bg};color:${col}">${esc(txt)}</div>`;}
  function row(k,v){return `<div class="det-row"><div class="det-key">${esc(String(k))}</div><div class="det-v">${esc(String(v))}</div></div>`;}

  // ── Node info bar (live count) ────────────────────────────────────────────
  function updateNodeInfo(){
    const hidden=new Set();
    document.querySelectorAll('.chip:not([data-cat="all"]).inactive').forEach(c=>hidden.add(c.dataset.cat));
    const cf=document.getElementById('conf-sel').value;
    const vis=nodes.filter(n=>{
      if(n.tier===0)return true;
      if(hidden.has(n.category||''))return false;
      if(n.tier===2){
        if(cf==='high'&&n.confidence!=='high')return false;
        if(cf==='highmed'&&n.confidence==='low')return false;
      }
      return true;
    }).length;
    document.getElementById('node-info').textContent=
      vis+' visible \u00B7 '+nodes.length+' total \u00B7 '+links.length+' connections';
  }
  updateNodeInfo();

  // ── Panel drag-resize ─────────────────────────────────────────────────────
  (function(){
    function makeDragger(handleId,getLeft,getRight,minL,minR){
      const handle=document.getElementById(handleId);
      if(!handle)return;
      let dragging=false,startX=0,startW=0;
      handle.addEventListener('mousedown',ev=>{
        dragging=true;startX=ev.clientX;startW=getLeft().offsetWidth;
        handle.classList.add('dragging');
        document.body.style.cssText+='cursor:col-resize!important;user-select:none!important';
        ev.preventDefault();
      });
      document.addEventListener('mousemove',ev=>{
        if(!dragging)return;
        const dx=ev.clientX-startX;
        const newW=Math.max(minL,Math.min(startW+dx,window.innerWidth-minR));
        getLeft().style.width=newW+'px';
      });
      document.addEventListener('mouseup',()=>{
        if(!dragging)return;
        dragging=false;handle.classList.remove('dragging');
        document.body.style.cursor='';document.body.style.userSelect='';
      });
    }
    makeDragger('rh-sidebar',
      ()=>document.getElementById('sidebar'),
      ()=>document.getElementById('canvas'),
      100,400);

    // Detail panel handle: appears/disappears with panel open/close
    const rhDetail=document.getElementById('rh-detail');
    const detPanelEl=document.getElementById('detail-panel');
    let _savedDetW=265;

    // Patch classList.add/remove to sync handle visibility and inline width
    const _origAdd=detPanelEl.classList.add.bind(detPanelEl.classList);
    const _origRemove=detPanelEl.classList.remove.bind(detPanelEl.classList);
    detPanelEl.classList.add=function(cls){
      _origAdd(cls);
      if(cls==='open'){
        rhDetail.style.display='block';
        detPanelEl.style.width=_savedDetW+'px';
      }
    };
    detPanelEl.classList.remove=function(cls){
      _origRemove(cls);
      if(cls==='open'){
        rhDetail.style.display='none';
        detPanelEl.style.width='';
      }
    };
    // Detail panel is on the RIGHT — dragging left grows it, dragging right shrinks it
    // Cannot reuse makeDragger (which sets left-element width; flex:1 on canvas ignores it)
    (function(){
      let dragging=false,startX=0,startW=0;
      rhDetail.addEventListener('mousedown',ev=>{
        dragging=true;startX=ev.clientX;startW=detPanelEl.offsetWidth;
        rhDetail.classList.add('dragging');
        detPanelEl.style.transition='none';
        document.body.style.cssText+='cursor:col-resize!important;user-select:none!important';
        ev.preventDefault();
      });
      document.addEventListener('mousemove',ev=>{
        if(!dragging)return;
        const dx=ev.clientX-startX;
        // Invert: drag left (dx<0) → panel wider; drag right (dx>0) → panel narrower
        const newW=Math.max(150,Math.min(startW-dx,window.innerWidth-300));
        detPanelEl.style.width=newW+'px';
        _savedDetW=newW;
      });
      document.addEventListener('mouseup',()=>{
        if(!dragging)return;
        dragging=false;rhDetail.classList.remove('dragging');
        detPanelEl.style.transition='';
        document.body.style.cursor='';document.body.style.userSelect='';
      });
    })();
  })();
})();
</script>
</body>
</html>"""


def _make_html(graph_json: str, stats_json: str, d3_url: str) -> str:
    return (
        _TEMPLATE.replace("/*OSINT_D3_PATH_9F2B7A*/", d3_url)
        .replace("null/*OSINT_GRAPH_9F2B7A*/", graph_json)
        .replace("null/*OSINT_STATS_9F2B7A*/", stats_json)
    )


# ── Public API ────────────────────────────────────────────────────────────────


def generate_graph(suspect_id: int, output_path: str = None) -> str:
    """Generate D3 relationship graph for a single suspect. Returns HTML file path."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    db = SessionLocal()
    try:
        suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
        if not suspect:
            raise ValueError(f"Suspect {suspect_id} not found")
        findings = db.query(Finding).filter(Finding.suspect_id == suspect_id).all()
        if not findings:
            raise ValueError(
                "No scan data found for this suspect. Run a scan first, then open the graph."
            )

        print(f"[*] Generating D3 graph: {suspect.input_value} ({len(findings)} findings)...")

        corr = analyze_correlations(findings)
        ents = extract_from_findings(findings)
        nodes, links = _build_graph_data(suspect, findings, corr, ents)
        stats = _build_stats(suspect, findings, ents, corr)

        html = _make_html(
            json.dumps({"nodes": nodes, "links": links}, ensure_ascii=False),
            json.dumps(stats, ensure_ascii=False),
            _d3_file_url(),
        )

        if not output_path:
            output_path = str(REPORTS_DIR / f"suspect_{suspect_id}_graph.html")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[+] Graph saved: {output_path}")
        return output_path
    finally:
        db.close()


def generate_batch_graph(suspect_ids: List[int], output_path: str = None) -> str:
    """Generate D3 relationship graph for multiple suspects. Returns HTML file path."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    db = SessionLocal()
    try:
        suspects = db.query(Suspect).filter(Suspect.id.in_(suspect_ids)).all()
        if not suspects:
            raise ValueError("No suspects found")

        print(f"[*] Generating batch D3 graph: {len(suspects)} targets...")

        all_nodes, all_links = [], []
        all_findings = []

        for idx, suspect in enumerate(suspects):
            color = _BATCH_SUSPECT_COLORS[idx % len(_BATCH_SUSPECT_COLORS)]
            prefix = f"s{suspect.id}_"
            findings = db.query(Finding).filter(Finding.suspect_id == suspect.id).all()
            all_findings.extend(findings)
            if not findings:
                continue
            corr = analyze_correlations([suspect.id])
            ents = extract_from_findings(findings)
            n, l = _build_graph_data(
                suspect, findings, corr, ents, suspect_color=color, id_prefix=prefix
            )
            all_nodes.extend(n)
            all_links.extend(l)

        # Aggregate stats + cross-suspect correlations
        if all_findings:
            ents_all = extract_from_findings(all_findings)
            corr_all = analyze_correlations([s.id for s in suspects])

            # Draw cross-suspect correlation edges (Fix 10)
            all_node_id_set = {n["id"] for n in all_nodes}
            for corr in corr_all.get("correlations") or []:
                ctype = corr.get("type", "")
                if ctype == "username_match":
                    evid = corr.get("evidence") or []
                    if isinstance(evid, list):
                        matching = [
                            nid
                            for nid in all_node_id_set
                            if any(nid.endswith(f"src_{s}") for s in evid)
                        ]
                        for i, a in enumerate(matching):
                            for b in matching[i + 1 :]:
                                if a.split("_")[0] != b.split("_")[0]:
                                    all_links.append(
                                        {
                                            "source": a,
                                            "target": b,
                                            "type": "correlation",
                                            "correlation_type": "cross_suspect",
                                            "label": "Same platform presence",
                                            "color": "#7B68AE",
                                            "width": 3.5,
                                            "dashed": True,
                                        }
                                    )
                elif ctype == "location_match":
                    srcs = corr.get("sources") or []
                    matching = [
                        nid
                        for nid in all_node_id_set
                        if any(nid.endswith(f"src_{s}") for s in srcs)
                    ]
                    for i, a in enumerate(matching):
                        for b in matching[i + 1 :]:
                            if a.split("_")[0] != b.split("_")[0]:
                                all_links.append(
                                    {
                                        "source": a,
                                        "target": b,
                                        "type": "correlation",
                                        "correlation_type": "cross_suspect_location",
                                        "label": f"Location: {str(corr.get('evidence', ''))[:25]}",
                                        "color": "#C58C5A",
                                        "width": 2.5,
                                        "dashed": True,
                                    }
                                )
                elif ctype == "bio_match":
                    s1_name = corr.get("source1", "")
                    s2_name = corr.get("source2", "")
                    m1 = [nid for nid in all_node_id_set if nid.endswith(f"src_{s1_name}")]
                    m2 = [nid for nid in all_node_id_set if nid.endswith(f"src_{s2_name}")]
                    for a in m1:
                        for b in m2:
                            if a.split("_")[0] != b.split("_")[0]:
                                conf = corr.get("confidence", 0.5)
                                all_links.append(
                                    {
                                        "source": a,
                                        "target": b,
                                        "type": "correlation",
                                        "correlation_type": "cross_suspect_bio",
                                        "label": f"Bio match ({int(conf * 100)}%)",
                                        "color": "#C18991",
                                        "width": 2,
                                        "dashed": True,
                                    }
                                )

            # Use first suspect as representative for header info
            stats = _build_stats(suspects[0], all_findings, ents_all, corr_all)
            stats["input_type"] = "batch"
            stats["input_value"] = f"{len(suspects)} targets"
        else:
            raise ValueError("No findings across any suspect")

        html = _make_html(
            json.dumps({"nodes": all_nodes, "links": all_links}, ensure_ascii=False),
            json.dumps(stats, ensure_ascii=False),
            _d3_file_url(),
        )

        # Fix 9: timestamp suffix prevents filename collision
        if not output_path:
            output_path = str(
                REPORTS_DIR / f"batch_graph_{len(suspects)}_targets_{int(time.time())}.html"
            )
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[+] Batch graph saved: {output_path}")
        return output_path
    finally:
        db.close()


if __name__ == "__main__":
    db = SessionLocal()
    latest = db.query(Suspect).order_by(Suspect.id.desc()).first()
    db.close()
    if latest:
        print(f"Generating graph for: {latest.input_value}")
        generate_graph(latest.id)
    else:
        print("No suspects in database. Run a scan first.")
