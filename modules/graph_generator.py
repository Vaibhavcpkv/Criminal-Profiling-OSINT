# modules/graph_generator.py

"""
Graph Generator using PyVis
Creates interactive HTML network visualization of OSINT findings
ENHANCED with Dark Web Detection
"""

from pyvis.network import Network
from app.db import SessionLocal
from app.models import Suspect, Finding
from modules.correlation_engine import analyze_correlations
import os
import re
from typing import Optional, List


def is_dark_web_finding(finding) -> bool:
    """Check if finding is from dark web sources"""
    dark_sources = [
        'ahmia.fi', 'ahmia', 'torch', 'dark web', 'darkweb', 
        'pastebin', 'onion', 'breach', '.onion', 'dark forums',
        'onion paste'
    ]
    
    source = (finding.source_name or '').lower()
    ftype = (finding.type or '').lower()
    
    return any(ds in source for ds in dark_sources) or 'darkweb' in ftype


def extract_onion_address(value: str) -> str:
    """Extract .onion address from value"""
    onion_pattern = r'([a-z2-7]{16,56}\.onion)'
    match = re.search(onion_pattern, value, re.IGNORECASE)
    return match.group(1) if match else None


def generate_graph(suspect_id: int, output_path: str = None) -> str:
    """
    Generate interactive network graph for a suspect's findings.
    ENHANCED with Dark Web detection and visualization
    Returns: path to generated HTML file
    """
    db = SessionLocal()
    try:
        # Get suspect
        suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
        
        if not suspect:
            raise ValueError(f"Suspect ID {suspect_id} not found")
        
        # Get all findings
        findings = db.query(Finding).filter(Finding.suspect_id == suspect_id).all()
        
        if not findings:
            raise ValueError(f"No findings for suspect ID {suspect_id}")
        
        print(f"[*] Generating graph for {suspect.input_value} ({len(findings)} findings)...")
        
        # Separate dark web findings
        dark_web_findings = [f for f in findings if is_dark_web_finding(f)]
        
        print(f"[*] Dark web findings detected: {len(dark_web_findings)}")
        
        # Create network
        net = Network(
            height="750px",
            width="100%",
            bgcolor="#222222",
            font_color="white",
            directed=False
        )
        
        # Physics options for better layout
        net.set_options("""
        {
          "physics": {
            "forceAtlas2Based": {
              "gravitationalConstant": -50,
              "centralGravity": 0.01,
              "springLength": 200,
              "springConstant": 0.08
            },
            "maxVelocity": 50,
            "solver": "forceAtlas2Based",
            "timestep": 0.35,
            "stabilization": {"iterations": 150}
          }
        }
        """)
        
        # Central suspect node (RED, LARGE)
        suspect_label = f"{suspect.input_type.upper()}\\n{suspect.input_value}"
        net.add_node(
            "suspect",
            label=suspect_label,
            color="#FF4444",
            size=40,
            shape="star",
            title=f"Target: {suspect.input_value}"
        )
        
        # Group findings by source
        by_source = {}
        for f in findings:
            source = f.source_name or "Unknown"
            if source not in by_source:
                by_source[source] = []
            by_source[source].append(f)
        
        # Color mapping for sources (ENHANCED with dark web colors)
        source_colors = {
            "Sherlock": "#4CAF50",      # Green
            "GitHub": "#9C27B0",        # Purple
            "Reddit": "#FF9800",        # Orange
            "Twitter": "#2196F3",       # Blue
            "Ahmia.fi": "#8B0000",      # 🌐 DARK RED for Dark Web
            "Ahmia": "#8B0000",         # 🌐 DARK RED
            "Torch": "#8B0000",         # 🌐 DARK RED
            "Dark Web Forums": "#DC143C",  # 🌐 CRIMSON
            "Pastebin": "#DC143C",      # 🌐 CRIMSON
            "Onion Paste Sites": "#8B0000",  # 🌐 DARK RED
            "Breach Monitoring": "#DC143C",  # 🌐 CRIMSON
            "Web Search": "#00BCD4",    # Cyan
            "HIBP": "#FFC107",          # Amber
            "WHOIS": "#795548",         # Brown
            "DNS": "#607D8B",           # Blue Grey
            "Normalization": "#CDDC39",  # Lime
        }
        
        # Track .onion addresses added
        onion_nodes_added = set()
        
        # Add source nodes and findings
        for source, source_findings in by_source.items():
            source_id = f"source_{source}"
            
            # Check if this is a dark web source
            is_dark_source = any(is_dark_web_finding(f) for f in source_findings)
            
            # Get color (dark web sources get special color)
            color = source_colors.get(source, "#999999")
            
            # 🌐 Dark web sources get diamond shape
            shape = "diamond" if is_dark_source else "box"
            
            # Add source node (MEDIUM)
            net.add_node(
                source_id,
                label=f"{'🌐 ' if is_dark_source else ''}{source}\\n({len(source_findings)})",
                color=color,
                size=30 if is_dark_source else 25,
                shape=shape,
                title=f"{'[DARK WEB] ' if is_dark_source else ''}{source}: {len(source_findings)} findings"
            )
            
            # Connect suspect to source (thicker edge for dark web)
            edge_width = 4 if is_dark_source else 3
            net.add_edge("suspect", source_id, width=edge_width, color=color if is_dark_source else None)
            
            # Add individual findings (SMALL) - limit to avoid clutter
            max_per_source = 15
            for i, finding in enumerate(source_findings[:max_per_source]):
                if not finding.value:
                    continue
                
                finding_id = f"finding_{finding.id}"
                
                # Truncate long values
                display_value = finding.value[:50]
                if len(finding.value) > 50:
                    display_value += "..."
                
                # Tooltip with full info
                tooltip = f"{finding.type}\\n{finding.value}"
                if finding.source_url:
                    tooltip += f"\\n{finding.source_url}"
                
                # 🧅 Extract .onion address for dark web findings
                if is_dark_web_finding(finding):
                    onion_address = extract_onion_address(finding.value)
                    if onion_address and onion_address not in onion_nodes_added:
                        onion_node_id = f"onion_{len(onion_nodes_added)}"
                        net.add_node(
                            onion_node_id,
                            label=f"🧅 {onion_address[:20]}...",
                            color="#4B0000",  # Very dark red
                            size=12,
                            shape="hexagon",
                            title=f".onion address: {onion_address}"
                        )
                        # Connect onion to source
                        net.add_edge(source_id, onion_node_id, width=2, color="#8B0000")
                        onion_nodes_added.add(onion_address)
                
                # Add finding node (SMALL)
                finding_color = "#FF6B6B" if is_dark_web_finding(finding) else color
                net.add_node(
                    finding_id,
                    label=display_value,
                    color=finding_color,
                    size=12 if is_dark_web_finding(finding) else 10,
                    shape="dot",
                    title=tooltip
                )
                
                # Connect source to finding
                net.add_edge(source_id, finding_id, width=1)
        
        # ==================== ADD CORRELATION EDGES ====================
        print("[*] Adding correlation edges to graph...")
        correlation_results = analyze_correlations(findings)
        correlations = correlation_results["correlations"]
        
        for corr in correlations:
            corr_type = corr.get("type")
            confidence = corr.get("confidence", 0.5)
            
            # Create correlation edge based on type
            if corr_type == "bio_match":
                source1 = f"source_{corr['source1']}"
                source2 = f"source_{corr['source2']}"
                
                # Add red correlation edge
                node_ids = [n['id'] for n in net.nodes]
                if source1 in node_ids and source2 in node_ids:
                    net.add_edge(
                        source1, source2,
                        color="#E74C3C",  # Red
                        width=4,
                        title=f"Identity Match: {int(confidence*100)}% bio similarity",
                        dashes=True
                    )
            
            elif corr_type == "location_match":
                # Link all sources with same location
                sources_nodes = [f"source_{s}" for s in corr.get("sources", [])]
                node_ids = [n['id'] for n in net.nodes]
                for i, s1 in enumerate(sources_nodes):
                    for s2 in sources_nodes[i+1:]:
                        if s1 in node_ids and s2 in node_ids:
                            net.add_edge(
                                s1, s2,
                                color="#F39C12",  # Orange
                                width=3,
                                title=f"Same Location: {corr['evidence']}",
                                dashes=True
                            )
        
        print(f"[✓] Added {len(correlations)} correlation edges to graph")
        
        # ==================== ADD LEGEND ====================
        print("[*] Adding legend to graph...")
        legend_text = [
            "🔴 Red Star = Target",
            "📦 Colored Boxes = Sources",
            "💎 Dark Red Diamonds = Dark Web Sources",  # 🌐 NEW
            "🧅 Hexagons = .onion Addresses",            # 🌐 NEW
            "⚫ Small Dots = Individual Findings",
            "",
            "━━ Solid Lines = Direct Findings",
            "- - Red Dashed = Identity Match (same bio)",
            "- - Orange Dashed = Location Match (same location)"
        ]
        
        if dark_web_findings:
            legend_text.insert(3, f"⚠️ {len(dark_web_findings)} DARK WEB MENTIONS DETECTED")
        
        # Add a legend node in top-right corner
        net.add_node(
            "legend",
            label="GRAPH LEGEND\\n\\n" + "\\n".join(legend_text),
            color="#333333",
            size=15,
            shape="box",
            font={"size": 10, "color": "white"},
            x=800,
            y=-400,
            physics=False  # Fixed position
        )
        
        # Generate HTML
        if not output_path:
            output_path = f"reports/suspect_{suspect_id}_graph.html"
        
        # Ensure reports directory exists
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        
        net.save_graph(output_path)
        print(f"[✓] Graph saved to: {output_path}")
        
        return output_path
    
    finally:
        db.close()


def generate_batch_graph(suspect_ids: List[int], output_path: str = None) -> str:
    """
    Generate interactive network graph for MULTIPLE suspects (BATCH MODE).
    Uses the SAME format as single graph, just with multiple targets.
    ENHANCED with Dark Web detection
    Returns: path to generated HTML file
    """
    db = SessionLocal()
    try:
        # Get all suspects
        suspects = db.query(Suspect).filter(Suspect.id.in_(suspect_ids)).all()
        
        if not suspects:
            raise ValueError("No suspects found")
        
        print(f"[*] Generating BATCH graph for {len(suspects)} targets...")
        
        # Create network (SAME STYLE AS ORIGINAL)
        net = Network(
            height="900px",  # Taller for multiple targets
            width="100%",
            bgcolor="#222222",
            font_color="white",
            directed=False
        )
        
        # Physics options (SAME AS ORIGINAL, slightly adjusted)
        net.set_options("""
        {
          "physics": {
            "forceAtlas2Based": {
              "gravitationalConstant": -70,
              "centralGravity": 0.015,
              "springLength": 250,
              "springConstant": 0.06
            },
            "maxVelocity": 50,
            "solver": "forceAtlas2Based",
            "timestep": 0.35,
            "stabilization": {"iterations": 200}
          }
        }
        """)
        
        # Color mapping for sources (SAME AS ORIGINAL + dark web)
        source_colors = {
            "Sherlock": "#4CAF50",
            "GitHub": "#9C27B0",
            "Reddit": "#FF9800",
            "Twitter": "#2196F3",
            "Ahmia.fi": "#8B0000",      # 🌐 DARK RED
            "Ahmia": "#8B0000",
            "Torch": "#8B0000",
            "Dark Web Forums": "#DC143C",
            "Pastebin": "#DC143C",
            "Onion Paste Sites": "#8B0000",
            "Breach Monitoring": "#DC143C",
            "Web Search": "#00BCD4",
            "HIBP": "#FFC107",
            "WHOIS": "#795548",
            "DNS": "#607D8B",
            "Normalization": "#CDDC39",
        }
        
        # Different colors for each target (stars)
        target_colors = [
            "#FF4444",  # Red
            "#44FF44",  # Green
            "#4444FF",  # Blue
            "#FFFF44",  # Yellow
            "#FF44FF",  # Magenta
            "#44FFFF",  # Cyan
            "#FFA500",  # Orange
            "#FF69B4",  # Pink
        ]
        
        total_dark_web = 0
        
        # Process each suspect
        for idx, suspect in enumerate(suspects):
            target_color = target_colors[idx % len(target_colors)]
            
            # Get all findings for this suspect
            findings = db.query(Finding).filter(Finding.suspect_id == suspect.id).all()
            
            # Count dark web
            dark_web_count = len([f for f in findings if is_dark_web_finding(f)])
            total_dark_web += dark_web_count
            
            print(f"[*] Adding target {idx+1}/{len(suspects)}: {suspect.input_value} ({len(findings)} findings, {dark_web_count} dark web)...")
            
            # Create unique suspect node ID
            suspect_node_id = f"suspect_{suspect.id}"
            
            # Add suspect node (STAR - SAME AS ORIGINAL)
            suspect_label = f"{suspect.input_type.upper()}\\n{suspect.input_value}"
            net.add_node(
                suspect_node_id,
                label=suspect_label,
                color=target_color,
                size=40,
                shape="star",
                title=f"Target {idx+1}: {suspect.input_value}"
            )
            
            # Group findings by source
            by_source = {}
            for f in findings:
                source = f.source_name or "Unknown"
                if source not in by_source:
                    by_source[source] = []
                by_source[source].append(f)
            
            # Add source nodes and findings for THIS suspect
            for source, source_findings in by_source.items():
                # Create unique source ID for this suspect
                source_id = f"source_{source}_{suspect.id}"
                
                # Check if dark web
                is_dark_source = any(is_dark_web_finding(f) for f in source_findings)
                
                color = source_colors.get(source, "#999999")
                shape = "diamond" if is_dark_source else "box"
                
                # Add source node (BOX/DIAMOND - SAME AS ORIGINAL + dark web)
                net.add_node(
                    source_id,
                    label=f"{'🌐 ' if is_dark_source else ''}{source}\\n({len(source_findings)})",
                    color=color,
                    size=30 if is_dark_source else 25,
                    shape=shape,
                    title=f"{suspect.input_value} - {'[DARK WEB] ' if is_dark_source else ''}{source}: {len(source_findings)} findings"
                )
                
                # Connect suspect to source (with target color)
                edge_width = 4 if is_dark_source else 3
                net.add_edge(suspect_node_id, source_id, width=edge_width, color=target_color)
                
                # Add individual findings (DOTS - SAME AS ORIGINAL)
                max_per_source = 12  # Slightly less per source for batch
                for i, finding in enumerate(source_findings[:max_per_source]):
                    if not finding.value:
                        continue
                    
                    finding_id = f"finding_{finding.id}"
                    
                    # Truncate long values
                    display_value = finding.value[:50]
                    if len(finding.value) > 50:
                        display_value += "..."
                    
                    # Tooltip with full info
                    tooltip = f"Target: {suspect.input_value}\\n{finding.type}\\n{finding.value}"
                    if finding.source_url:
                        tooltip += f"\\n{finding.source_url}"
                    
                    # Add finding node (SMALL DOT)
                    finding_color = "#FF6B6B" if is_dark_web_finding(finding) else color
                    net.add_node(
                        finding_id,
                        label=display_value,
                        color=finding_color,
                        size=12 if is_dark_web_finding(finding) else 10,
                        shape="dot",
                        title=tooltip
                    )
                    
                    # Connect source to finding
                    net.add_edge(source_id, finding_id, width=1)
            
            # ==================== ADD CORRELATION EDGES FOR THIS SUSPECT ====================
            correlation_results = analyze_correlations(findings)
            correlations = correlation_results["correlations"]
            
            for corr in correlations:
                corr_type = corr.get("type")
                confidence = corr.get("confidence", 0.5)
                
                if corr_type == "bio_match":
                    source1 = f"source_{corr['source1']}_{suspect.id}"
                    source2 = f"source_{corr['source2']}_{suspect.id}"
                    
                    node_ids = [n['id'] for n in net.nodes]
                    if source1 in node_ids and source2 in node_ids:
                        net.add_edge(
                            source1, source2,
                            color="#E74C3C",
                            width=4,
                            title=f"{suspect.input_value} - Identity Match: {int(confidence*100)}% bio similarity",
                            dashes=True
                        )
                
                elif corr_type == "location_match":
                    sources_nodes = [f"source_{s}_{suspect.id}" for s in corr.get("sources", [])]
                    node_ids = [n['id'] for n in net.nodes]
                    for i, s1 in enumerate(sources_nodes):
                        for s2 in sources_nodes[i+1:]:
                            if s1 in node_ids and s2 in node_ids:
                                net.add_edge(
                                    s1, s2,
                                    color="#F39C12",
                                    width=3,
                                    title=f"{suspect.input_value} - Same Location: {corr['evidence']}",
                                    dashes=True
                                )
        
        # ==================== ADD LEGEND ====================
        print("[*] Adding legend to batch graph...")
        legend_text = [
            "🌟 Stars = Targets (different colors)",
            "📦 Colored Boxes = Sources",
            "💎 Dark Red Diamonds = Dark Web Sources",  # 🌐 NEW
            "⚫ Small Dots = Individual Findings",
            "",
            "━━ Solid Lines = Direct Findings",
            "- - Red Dashed = Identity Match",
            "- - Orange Dashed = Location Match",
            "",
            f"Total Targets: {len(suspects)}"
        ]
        
        if total_dark_web > 0:
            legend_text.insert(3, f"⚠️ {total_dark_web} TOTAL DARK WEB MENTIONS")
        
        net.add_node(
            "batch_legend",
            label="BATCH GRAPH LEGEND\\n\\n" + "\\n".join(legend_text),
            color="#333333",
            size=18,
            shape="box",
            font={"size": 11, "color": "white"},
            x=900,
            y=-450,
            physics=False
        )
        
        # Generate HTML
        if not output_path:
            output_path = f"reports/batch_graph_{len(suspects)}_targets.html"
        
        # Ensure reports directory exists
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        
        net.save_graph(output_path)
        print(f"[✓] Batch graph saved to: {output_path}")
        
        return output_path
    
    finally:
        db.close()


# Test block
if __name__ == "__main__":
    # Test with latest suspect
    db = SessionLocal()
    latest = db.query(Suspect).order_by(Suspect.id.desc()).first()
    db.close()
    
    if latest:
        print(f"Generating graph for latest suspect: {latest.input_value}")
        path = generate_graph(latest.id)
        print(f"Open this file in browser: {path}")
    else:
        print("No suspects in database. Run a scan first.")
