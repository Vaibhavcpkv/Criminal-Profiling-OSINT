"""
Enhanced Unified Batch Report Generator with All Sections
Complete analysis with detailed findings and cross-correlations
ENHANCED with Dark Web Detection
"""

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from datetime import datetime
from app.db import SessionLocal
from app.models import Suspect, Finding
from collections import Counter
from typing import List
import re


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


def generate_unified_batch_report(suspect_ids: List[int], batch_identifiers: List = None, output_path: str = None) -> str:
    """
    Generate unified PDF report for multiple suspects with complete analysis
    ENHANCED with Dark Web Detection
    
    Args:
        suspect_ids: List of suspect database IDs
        batch_identifiers: List of batch identifiers (optional)
        output_path: Custom output path (optional)
    """
    db = SessionLocal()
    
    try:
        suspects = db.query(Suspect).filter(Suspect.id.in_(suspect_ids)).all()
        
        if not suspects:
            raise ValueError("No suspects found")
        
        # Generate filename
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"reports/UNIFIED_Batch_Report_{timestamp}.pdf"
        
        # Create PDF
        doc = SimpleDocTemplate(output_path, pagesize=letter)
        story = []
        
        # Enhanced Styles
        styles = getSampleStyleSheet()
        
        # Title Style
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=26,
            textColor=colors.HexColor('#1A237E'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )
        
        # Subtitle Style
        subtitle_style = ParagraphStyle(
            'CustomSubtitle',
            parent=styles['Heading2'],
            fontSize=18,
            textColor=colors.white,
            spaceAfter=15,
            spaceBefore=20,
            fontName='Helvetica-Bold',
            alignment=TA_LEFT,
            backColor=colors.HexColor('#3F51B5'),
            borderPadding=12
        )
        
        # 🌐 Dark Web Subtitle Style
        dark_subtitle_style = ParagraphStyle(
            'DarkWebSubtitle',
            parent=styles['Heading2'],
            fontSize=18,
            textColor=colors.white,
            spaceAfter=15,
            spaceBefore=20,
            fontName='Helvetica-Bold',
            alignment=TA_LEFT,
            backColor=colors.HexColor('#8B0000'),  # Dark red
            borderPadding=12
        )
        
        # Section Style
        section_style = ParagraphStyle(
            'SectionHeader',
            parent=styles['Heading3'],
            fontSize=14,
            textColor=colors.HexColor('#1976D2'),
            spaceAfter=10,
            spaceBefore=15,
            fontName='Helvetica-Bold'
        )
        
        # 🌐 Dark Web Section Style
        dark_section_style = ParagraphStyle(
            'DarkSectionHeader',
            parent=styles['Heading3'],
            fontSize=14,
            textColor=colors.HexColor('#8B0000'),
            spaceAfter=10,
            spaceBefore=15,
            fontName='Helvetica-Bold'
        )
        
        # Body Style
        body_style = ParagraphStyle(
            'CustomBody',
            parent=styles['BodyText'],
            fontSize=10,
            textColor=colors.HexColor('#263238'),
            spaceAfter=8,
            leading=14,
            alignment=TA_JUSTIFY
        )
        
        # Alert Style
        alert_style = ParagraphStyle(
            'AlertStyle',
            parent=styles['BodyText'],
            fontSize=11,
            textColor=colors.HexColor('#B71C1C'),
            spaceAfter=10,
            fontName='Helvetica-Bold',
            backColor=colors.HexColor('#FFEBEE'),
            borderPadding=8
        )
        
        # 🌐 Dark Web Alert Style
        dark_alert_style = ParagraphStyle(
            'DarkWebAlert',
            parent=styles['BodyText'],
            fontSize=12,
            textColor=colors.whitesmoke,
            spaceAfter=12,
            fontName='Helvetica-Bold',
            backColor=colors.HexColor('#8B0000'),
            borderPadding=10,
            alignment=TA_CENTER
        )
        
        # === COLLECT ALL FINDINGS AND STATS ===
        all_findings = []
        target_stats = {}
        total_dark_web = 0
        dark_web_targets = {}  # Track which targets have dark web exposure
        
        for suspect in suspects:
            findings = db.query(Finding).filter(Finding.suspect_id == suspect.id).all()
            all_findings.extend(findings)
            
            # 🌐 Count dark web findings per target
            dark_web_findings = [f for f in findings if is_dark_web_finding(f)]
            dark_web_count = len(dark_web_findings)
            total_dark_web += dark_web_count
            
            if dark_web_count > 0:
                dark_web_targets[suspect.id] = {
                    'suspect': suspect,
                    'dark_findings': dark_web_findings,
                    'count': dark_web_count
                }
            
            target_stats[suspect.id] = {
                'suspect': suspect,
                'findings': findings,
                'count': len(findings),
                'dark_web_count': dark_web_count  # 🌐 Track dark web per target
            }
        
        print(f"[*] Unified Batch Report: {len(all_findings)} total findings ({total_dark_web} dark web)")
        
        # === TITLE PAGE ===
        story.append(Spacer(1, 0.5*inch))
        story.append(Paragraph("🎯 UNIFIED OSINT BATCH REPORT", title_style))
        story.append(Paragraph(f"Multi-Target Intelligence Analysis", 
                              ParagraphStyle('subtitle2', parent=body_style, alignment=TA_CENTER, fontSize=12, textColor=colors.HexColor('#546E7A'))))
        story.append(Spacer(1, 0.3*inch))
        
        # 🌐 Add dark web warning banner if detected
        if total_dark_web > 0:
            story.append(Paragraph(f"⚠️ {total_dark_web} DARK WEB MENTIONS DETECTED ACROSS {len(dark_web_targets)} TARGET(S) ⚠️", dark_alert_style))
            story.append(Spacer(1, 0.2*inch))
        
        # Overview Table
        overview_data = [
            ['BATCH OVERVIEW', ''],
            ['Total Targets:', str(len(suspects))],
            ['Report Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['Analysis Type:', 'Cross-Correlation & Pattern Detection'],
            ['🌐 Dark Web Exposure:', f"{len(dark_web_targets)} targets" if total_dark_web > 0 else "None detected"]  # 🌐 NEW
        ]
        
        overview_table = Table(overview_data, colWidths=[2.5*inch, 3.5*inch])
        overview_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3F51B5')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 13),
            ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 1), (-1, -1), 11),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#E8EAF6')),
            ('GRID', (0, 0), (-1, -1), 1.5, colors.HexColor('#3F51B5')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 15),
            ('RIGHTPADDING', (0, 0), (-1, -1), 15),
            ('TOPPADDING', (0, 0), (-1, -1), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
        ]))
        story.append(overview_table)
        story.append(Spacer(1, 0.4*inch))
        
        # === TARGETS SUMMARY ===
        story.append(Paragraph("📋 TARGETS SUMMARY", subtitle_style))
        story.append(Spacer(1, 0.1*inch))
        
        targets_data = [['#', 'Type', 'Value', 'Findings', '🌐 Dark Web', 'Scan Date']]  # 🌐 NEW COLUMN
        
        for idx, suspect in enumerate(suspects, 1):
            stats = target_stats[suspect.id]
            dark_count = stats['dark_web_count']
            
            targets_data.append([
                str(idx),
                suspect.input_type.upper(),
                suspect.input_value,
                str(stats['count']),
                str(dark_count) if dark_count > 0 else '-',  # 🌐 Show dark web count
                suspect.created_at.strftime('%Y-%m-%d')
            ])
        
        targets_table = Table(targets_data, colWidths=[0.4*inch, 0.8*inch, 2*inch, 0.8*inch, 0.8*inch, 1.2*inch])
        
        # Build table style
        targets_table_style = [
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1976D2')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
            ('ALIGN', (3, 0), (4, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F5F5F5')]),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#BDBDBD')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]
        
        # 🌐 Highlight rows with dark web findings
        for idx, suspect in enumerate(suspects, 1):
            stats = target_stats[suspect.id]
            if stats['dark_web_count'] > 0:
                targets_table_style.append(('BACKGROUND', (4, idx), (4, idx), colors.HexColor('#FFE6E6')))
                targets_table_style.append(('TEXTCOLOR', (4, idx), (4, idx), colors.HexColor('#8B0000')))
                targets_table_style.append(('FONTNAME', (4, idx), (4, idx), 'Helvetica-Bold'))
        
        targets_table.setStyle(TableStyle(targets_table_style))
        story.append(targets_table)
        story.append(Spacer(1, 0.3*inch))
        
        # === 🌐 DARK WEB INTELLIGENCE SECTION (if findings exist) ===
        if dark_web_targets:
            story.append(PageBreak())
            story.append(Paragraph("🌐 DARK WEB INTELLIGENCE", dark_subtitle_style))
            story.append(Spacer(1, 0.15*inch))
            
            story.append(Paragraph(
                f"<b>CRITICAL:</b> {total_dark_web} dark web mentions detected across {len(dark_web_targets)} target(s). "
                "These findings indicate potential exposure on underground networks, breach databases, or Tor hidden services.",
                alert_style
            ))
            story.append(Spacer(1, 0.15*inch))
            
            # Show dark web findings per target
            for suspect_id, dark_data in dark_web_targets.items():
                suspect = dark_data['suspect']
                dark_findings = dark_data['dark_findings']
                
                story.append(Paragraph(f"🌐 Target: {suspect.input_value} ({dark_data['count']} mentions)", dark_section_style))
                
                # Group by source
                dark_by_source = {}
                for f in dark_findings:
                    source = f.source_name or "Unknown"
                    if source not in dark_by_source:
                        dark_by_source[source] = []
                    dark_by_source[source].append(f)
                
                # Build dark web table
                dark_data_table = [['Source', 'Type', 'Details', 'Conf.']]
                
                for source, source_findings in dark_by_source.items():
                    for finding in source_findings[:8]:  # Top 8 per target
                        value = finding.value[:60] + '...' if len(finding.value) > 60 else finding.value
                        
                        # Check for .onion
                        onion_addr = extract_onion_address(finding.value)
                        if onion_addr:
                            value = f"🧅 {onion_addr[:25]}..."
                        
                        conf = (finding.confidence or 'low')[:3].upper()
                        
                        dark_data_table.append([
                            source,
                            finding.type,
                            value,
                            conf
                        ])
                
                dark_findings_table = Table(dark_data_table, colWidths=[1.2*inch, 1.2*inch, 3*inch, 0.6*inch])
                dark_findings_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#8B0000')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('ALIGN', (3, 0), (3, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 9),
                    ('FONTSIZE', (0, 1), (-1, -1), 8),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#FFE6E6')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#8B0000')),
                    ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                    ('LEFTPADDING', (0, 0), (-1, -1), 8),
                    ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                    ('TOPPADDING', (0, 0), (-1, -1), 5),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                ]))
                story.append(dark_findings_table)
                story.append(Spacer(1, 0.2*inch))
            
            story.append(PageBreak())
        
        # === HIGH-CONFIDENCE DISCOVERIES ===
        story.append(Paragraph("⭐ HIGH-CONFIDENCE DISCOVERIES", subtitle_style))
        story.append(Spacer(1, 0.15*inch))
        
        high_conf_findings = [f for f in all_findings if f.confidence == 'high']
        
        if high_conf_findings:
            story.append(Paragraph(f"<b>{len(high_conf_findings)} high-confidence findings detected</b> - These are verified and reliable discoveries.", alert_style))
            story.append(Spacer(1, 0.1*inch))
            
            hc_data = [['Target', 'Source', 'Type', 'Discovery']]
            
            for finding in high_conf_findings[:20]:  # Top 20 high-confidence
                target = next((s for s in suspects if s.id == finding.suspect_id), None)
                target_name = target.input_value if target else "Unknown"
                
                # Truncate value
                value = finding.value[:60] + '...' if len(finding.value) > 60 else finding.value
                
                hc_data.append([
                    target_name,
                    finding.source_name or 'Unknown',
                    finding.type,
                    value
                ])
            
            hc_table = Table(hc_data, colWidths=[1.3*inch, 1*inch, 1.2*inch, 2.5*inch])
            hc_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2E7D32')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#E8F5E9')),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#66BB6A')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
                ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]))
            story.append(hc_table)
            
            if len(high_conf_findings) > 20:
                story.append(Spacer(1, 0.1*inch))
                story.append(Paragraph(f"<i>+ {len(high_conf_findings) - 20} more high-confidence findings</i>", body_style))
        else:
            story.append(Paragraph("No high-confidence findings in this batch.", body_style))
        
        story.append(Spacer(1, 0.3*inch))
        
        # === KEY FINDINGS PER TARGET ===
        story.append(Paragraph("🔑 KEY FINDINGS PER TARGET", subtitle_style))
        story.append(Spacer(1, 0.15*inch))
        
        for idx, (suspect_id, stats) in enumerate(target_stats.items(), 1):
            suspect = stats['suspect']
            findings = stats['findings']
            
            story.append(Paragraph(f"<b>Target {idx}: {suspect.input_value}</b> ({suspect.input_type.upper()})", section_style))
            
            if not findings:
                story.append(Paragraph("No findings for this target.", body_style))
                story.append(Spacer(1, 0.15*inch))
                continue
            
            # Group by source
            by_source = {}
            for f in findings:
                source = f.source_name or "Unknown"
                if source not in by_source:
                    by_source[source] = []
                by_source[source].append(f)
            
            # Show findings per source
            findings_data = [['Source', 'Type', 'Finding', 'Conf.']]
            
            for source, source_findings in sorted(by_source.items(), key=lambda x: len(x[1]), reverse=True):
                # Show top 5 per source
                for finding in source_findings[:5]:
                    value = finding.value[:50] + '...' if len(finding.value) > 50 else finding.value
                    conf = (finding.confidence or 'low')[:3].upper()
                    
                    findings_data.append([
                        source,
                        finding.type,
                        value,
                        conf
                    ])
                
                if len(source_findings) > 5:
                    findings_data.append([
                        f"↳ {source}",
                        f"+ {len(source_findings) - 5} more",
                        "",
                        ""
                    ])
            
            findings_table = Table(findings_data, colWidths=[1.2*inch, 1.2*inch, 3*inch, 0.6*inch])
            findings_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#5E35B1')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('ALIGN', (3, 0), (3, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F5F5F5')]),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#BDBDBD')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
                ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ]))
            story.append(findings_table)
            story.append(Spacer(1, 0.2*inch))
        
        # === PAGE BREAK ===
        story.append(PageBreak())
        
        # === CROSS-CORRELATION ANALYSIS ===
        story.append(Paragraph("🔗 CROSS-CORRELATION ANALYSIS", subtitle_style))
        story.append(Spacer(1, 0.15*inch))
        
        # Find shared sources
        source_mapping = {}
        for suspect_id, stats in target_stats.items():
            for finding in stats['findings']:
                source = finding.source_name or "Unknown"
                if source not in source_mapping:
                    source_mapping[source] = []
                if suspect_id not in source_mapping[source]:
                    source_mapping[source].append(suspect_id)
        
        # Find sources shared by multiple targets
        shared_sources = {src: ids for src, ids in source_mapping.items() if len(ids) > 1}
        
        if shared_sources:
            story.append(Paragraph("⚠️ <b>SHARED DATA SOURCES DETECTED</b> - Indicates potential connections", alert_style))
            story.append(Spacer(1, 0.1*inch))
            
            shared_data = [['Data Source', 'Targets Found', 'Target Names']]
            
            for source, suspect_ids in sorted(shared_sources.items(), key=lambda x: len(x[1]), reverse=True):
                target_names = [target_stats[sid]['suspect'].input_value for sid in suspect_ids]
                shared_data.append([
                    source,
                    str(len(suspect_ids)),
                    ', '.join(target_names[:3]) + ('...' if len(target_names) > 3 else '')
                ])
            
            shared_table = Table(shared_data, colWidths=[1.5*inch, 1.2*inch, 3.3*inch])
            shared_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#D32F2F')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('ALIGN', (1, 0), (1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('FONTSIZE', (0, 1), (-1, -1), 9),
                ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#FFEBEE')),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#D32F2F')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('RIGHTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            story.append(shared_table)
            story.append(Spacer(1, 0.2*inch))
        else:
            story.append(Paragraph("✓ No shared data sources detected between targets.", body_style))
            story.append(Spacer(1, 0.2*inch))
        
        # === PATTERN DETECTION ===
        story.append(Paragraph("🔍 PATTERN DETECTION", section_style))
        
        # Find common finding types
        type_mapping = {}
        for suspect_id, stats in target_stats.items():
            for finding in stats['findings']:
                ftype = finding.type
                if ftype not in type_mapping:
                    type_mapping[ftype] = set()
                type_mapping[ftype].add(suspect_id)
        
        common_types = {t: ids for t, ids in type_mapping.items() if len(ids) > 1}
        
        if common_types:
            pattern_data = [['Finding Type', 'Targets', 'Frequency']]
            
            for ftype, suspect_ids in sorted(common_types.items(), key=lambda x: len(x[1]), reverse=True):
                pattern_data.append([
                    ftype,
                    f"{len(suspect_ids)}/{len(suspects)}",
                    '●' * len(suspect_ids)
                ])
            
            pattern_table = Table(pattern_data, colWidths=[2.5*inch, 1.2*inch, 2.3*inch])
            pattern_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#F57C00')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('ALIGN', (1, 0), (1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('FONTSIZE', (0, 1), (-1, -1), 9),
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#FFF3E0')]),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#BDBDBD')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 10),
                ('RIGHTPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ]))
            story.append(pattern_table)
        else:
            story.append(Paragraph("No common patterns detected.", body_style))
        
        story.append(Spacer(1, 0.3*inch))
        
        # === AGGREGATE STATISTICS ===
        story.append(Paragraph("📊 AGGREGATE STATISTICS", subtitle_style))
        story.append(Spacer(1, 0.1*inch))
        
        total_findings = len(all_findings)
        all_sources = Counter(f.source_name for f in all_findings)
        all_confidence = Counter(f.confidence or 'low' for f in all_findings)
        
        stats_data = [
            ['Metric', 'Value', 'Distribution'],
            ['Total Findings', str(total_findings), '100%'],
            ['Unique Sources', str(len(all_sources)), f"{len(all_sources)} different platforms"],
            ['High Confidence', str(all_confidence.get('high', 0)), f"{int(all_confidence.get('high', 0)/total_findings*100) if total_findings > 0 else 0}%"],
            ['Medium Confidence', str(all_confidence.get('medium', 0)), f"{int(all_confidence.get('medium', 0)/total_findings*100) if total_findings > 0 else 0}%"],
            ['Low Confidence', str(all_confidence.get('low', 0)), f"{int(all_confidence.get('low', 0)/total_findings*100) if total_findings > 0 else 0}%"],
            ['🌐 Dark Web Total', str(total_dark_web), f"{int(total_dark_web/total_findings*100) if total_findings > 0 else 0}%"],  # 🌐 NEW
        ]
        
        stats_table = Table(stats_data, colWidths=[2.2*inch, 1.5*inch, 2.3*inch])
        
        # Build table style
        stats_table_style = [
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#388E3C')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('ALIGN', (1, 0), (1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#E8F5E9')]),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#BDBDBD')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('RIGHTPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]
        
        # 🌐 Highlight dark web row if findings exist
        if total_dark_web > 0:
            stats_table_style.append(('BACKGROUND', (0, 6), (-1, 6), colors.HexColor('#FFE6E6')))
            stats_table_style.append(('TEXTCOLOR', (0, 6), (0, 6), colors.HexColor('#8B0000')))
            stats_table_style.append(('FONTNAME', (0, 6), (-1, 6), 'Helvetica-Bold'))
        
        stats_table.setStyle(TableStyle(stats_table_style))
        story.append(stats_table)
        story.append(Spacer(1, 0.3*inch))
        
        # === TOP DATA SOURCES ===
        story.append(Paragraph("🏆 TOP DATA SOURCES", section_style))
        
        top_sources_data = [['Rank', 'Source', 'Findings', 'Percentage']]
        
        for idx, (source, count) in enumerate(all_sources.most_common(8), 1):
            percentage = f"{int(count/total_findings*100)}%"
            top_sources_data.append([
                str(idx),
                source,
                str(count),
                percentage
            ])
        
        sources_table = Table(top_sources_data, colWidths=[0.5*inch, 2.5*inch, 1.5*inch, 1.5*inch])
        sources_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#5E35B1')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (0, -1), 'CENTER'),
            ('ALIGN', (2, 0), (3, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F3E5F5')]),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#BDBDBD')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('RIGHTPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        story.append(sources_table)
        
        # === FOOTER ===
        story.append(Spacer(1, 0.5*inch))
        footer_style = ParagraphStyle(
            'Footer',
            parent=styles['Normal'],
            fontSize=8,
            textColor=colors.HexColor('#607D8B'),
            alignment=TA_CENTER
        )
        story.append(Paragraph("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", footer_style))
        story.append(Paragraph("Generated by OSINT Profiler - Criminal Profiling Using OSINT", footer_style))
        story.append(Paragraph(f"Unified Batch Report | {len(suspects)} Targets | Confidential", footer_style))
        
        # Build PDF
        doc.build(story)
        
        print(f"[✓] Unified Batch Report saved to: {output_path}")
        
        return output_path
        
    finally:
        db.close()
