"""
Enhanced PDF Report Generator with Better Colors & Organization
ENHANCED with Dark Web Detection
"""

from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from datetime import datetime
from app.db import SessionLocal
from app.models import Suspect, Finding
from collections import Counter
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


def generate_pdf_report(suspect_id: int, output_path: str = None) -> str:
    """
    Generate enhanced PDF report for a suspect
    ENHANCED with Dark Web Detection
    
    Args:
        suspect_id: Suspect database ID
        output_path: Custom output path (optional)
    """
    db = SessionLocal()
    try:
        suspect = db.query(Suspect).filter(Suspect.id == suspect_id).first()
        
        if not suspect:
            raise ValueError(f"Suspect {suspect_id} not found")
        
        findings = db.query(Finding).filter(
            Finding.suspect_id == suspect_id
        ).order_by(Finding.captured_at.desc()).all()
        
        if not findings:
            raise ValueError(f"No findings for suspect {suspect_id}")
        
        # 🌐 Separate dark web findings
        dark_web_findings = [f for f in findings if is_dark_web_finding(f)]
        regular_findings = [f for f in findings if not is_dark_web_finding(f)]
        
        print(f"[*] PDF Report: {len(findings)} total findings ({len(dark_web_findings)} dark web)")
        
        # Generate filename
        if not output_path:
            safe_value = suspect.input_value.replace('/', '_').replace('\\', '_')
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"reports/OSINT_Report_{safe_value}_{timestamp}.pdf"
        
        # Create PDF
        doc = SimpleDocTemplate(output_path, pagesize=letter)
        story = []
        
        # Enhanced Styles
        styles = getSampleStyleSheet()
        
        # Title Style
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#2C3E50'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )
        
        # Subtitle Style
        subtitle_style = ParagraphStyle(
            'CustomSubtitle',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#34495E'),
            spaceAfter=12,
            spaceBefore=20,
            fontName='Helvetica-Bold',
            borderPadding=10,
            backColor=colors.HexColor('#ECF0F1')
        )
        
        # 🌐 Dark Web Alert Style
        dark_web_alert_style = ParagraphStyle(
            'DarkWebAlert',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=colors.whitesmoke,
            spaceAfter=12,
            spaceBefore=15,
            fontName='Helvetica-Bold',
            borderPadding=10,
            backColor=colors.HexColor('#8B0000'),  # Dark red
            alignment=TA_CENTER
        )
        
        # Section Header Style
        section_style = ParagraphStyle(
            'SectionHeader',
            parent=styles['Heading3'],
            fontSize=14,
            textColor=colors.HexColor('#2980B9'),
            spaceAfter=10,
            spaceBefore=15,
            fontName='Helvetica-Bold'
        )
        
        # 🌐 Dark Web Section Header
        dark_section_style = ParagraphStyle(
            'DarkSectionHeader',
            parent=styles['Heading3'],
            fontSize=14,
            textColor=colors.HexColor('#8B0000'),  # Dark red
            spaceAfter=10,
            spaceBefore=15,
            fontName='Helvetica-Bold'
        )
        
        # Body Style
        body_style = ParagraphStyle(
            'CustomBody',
            parent=styles['BodyText'],
            fontSize=10,
            textColor=colors.HexColor('#2C3E50'),
            spaceAfter=8,
            leading=14
        )
        
        # === TITLE PAGE ===
        story.append(Spacer(1, 0.5*inch))
        story.append(Paragraph("🔍 OSINT INTELLIGENCE REPORT", title_style))
        story.append(Spacer(1, 0.3*inch))
        
        # 🌐 Add dark web warning banner if detected
        if dark_web_findings:
            story.append(Paragraph(f"⚠️ {len(dark_web_findings)} DARK WEB MENTIONS DETECTED ⚠️", dark_web_alert_style))
            story.append(Spacer(1, 0.2*inch))
        
        # Target Info Box
        target_data = [
            ['Target Information', ''],
            ['Type:', suspect.input_type.upper()],
            ['Value:', suspect.input_value],
            ['Scan Date:', suspect.created_at.strftime('%Y-%m-%d %H:%M:%S')],
            ['Report Generated:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')]
        ]
        
        target_table = Table(target_data, colWidths=[2*inch, 4*inch])
        target_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2980B9')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#ECF0F1')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#BDC3C7')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 12),
            ('RIGHTPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
        ]))
        story.append(target_table)
        story.append(Spacer(1, 0.3*inch))
        
        # === EXECUTIVE SUMMARY ===
        story.append(Paragraph("📊 EXECUTIVE SUMMARY", subtitle_style))
        
        # Count statistics
        source_counts = Counter(f.source_name for f in findings)
        confidence_counts = Counter(f.confidence for f in findings)
        type_counts = Counter(f.type for f in findings)
        
        summary_data = [
            ['Metric', 'Count', 'Details'],
            ['Total Findings', str(len(findings)), 'All data points collected'],
            ['Data Sources', str(len(source_counts)), ', '.join(list(source_counts.keys())[:5])],
            ['High Confidence', str(confidence_counts.get('high', 0)), 'Verified information'],
            ['Medium Confidence', str(confidence_counts.get('medium', 0)), 'Likely accurate'],
            ['Low Confidence', str(confidence_counts.get('low', 0)), 'Requires verification'],
            # 🌐 Add dark web row
            ['🌐 Dark Web Mentions', str(len(dark_web_findings)), 'Underground sources detected'],
        ]
        
        summary_table = Table(summary_data, colWidths=[2*inch, 1.5*inch, 2.5*inch])
        
        # Build table style
        summary_table_style = [
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#27AE60')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('ALIGN', (1, 0), (1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTNAME', (1, 1), (1, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8F9FA')]),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#BDC3C7')),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('RIGHTPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]
        
        # 🌐 Highlight dark web row if findings exist
        if dark_web_findings:
            summary_table_style.append(('BACKGROUND', (0, 6), (-1, 6), colors.HexColor('#FFE6E6')))
            summary_table_style.append(('TEXTCOLOR', (0, 6), (0, 6), colors.HexColor('#8B0000')))
            summary_table_style.append(('FONTNAME', (0, 6), (-1, 6), 'Helvetica-Bold'))
        
        summary_table.setStyle(TableStyle(summary_table_style))
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))
        
        # === 🌐 DARK WEB SECTION (if findings exist) ===
        if dark_web_findings:
            story.append(PageBreak())
            story.append(Paragraph("🌐 DARK WEB INTELLIGENCE", dark_web_alert_style))
            story.append(Spacer(1, 0.1*inch))
            
            # Group dark web findings by source
            dark_by_source = {}
            for f in dark_web_findings:
                source = f.source_name or "Unknown"
                if source not in dark_by_source:
                    dark_by_source[source] = []
                dark_by_source[source].append(f)
            
            for source_name, source_findings in dark_by_source.items():
                story.append(Paragraph(f"🌐 {source_name} ({len(source_findings)} mentions)", dark_section_style))
                
                # Build findings table
                findings_data = [['Type', 'Information', 'Confidence']]
                
                for finding in source_findings[:15]:  # Limit to 15 per source
                    # Truncate value
                    value = finding.value[:80] + '...' if len(finding.value) > 80 else finding.value
                    
                    # Check for .onion address
                    onion_addr = extract_onion_address(finding.value)
                    if onion_addr:
                        value = f"🧅 {onion_addr[:30]}... | {value[:40]}"
                    
                    # Color code confidence
                    conf = finding.confidence or 'low'
                    
                    findings_data.append([
                        finding.type,
                        value,
                        conf.upper()
                    ])
                
                findings_table = Table(findings_data, colWidths=[1.5*inch, 3.5*inch, 1*inch])
                
                # Apply styles with red theme
                table_style = [
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#8B0000')),  # Dark red header
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('ALIGN', (2, 0), (2, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 1), (-1, -1), 8),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#FFE6E6')),  # Light red background
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#8B0000')),  # Red grid
                    ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                    ('LEFTPADDING', (0, 0), (-1, -1), 8),
                    ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                    ('TOPPADDING', (0, 0), (-1, -1), 6),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]
                
                # Add confidence color coding
                for i, finding in enumerate(source_findings[:15], start=1):
                    conf = finding.confidence or 'low'
                    if conf == 'high':
                        table_style.append(('BACKGROUND', (2, i), (2, i), colors.HexColor('#27AE60')))
                        table_style.append(('TEXTCOLOR', (2, i), (2, i), colors.whitesmoke))
                    elif conf == 'medium':
                        table_style.append(('BACKGROUND', (2, i), (2, i), colors.HexColor('#F39C12')))
                        table_style.append(('TEXTCOLOR', (2, i), (2, i), colors.whitesmoke))
                    else:
                        table_style.append(('BACKGROUND', (2, i), (2, i), colors.HexColor('#95A5A6')))
                        table_style.append(('TEXTCOLOR', (2, i), (2, i), colors.whitesmoke))
                
                findings_table.setStyle(TableStyle(table_style))
                story.append(findings_table)
                story.append(Spacer(1, 0.2*inch))
        
        # === FINDINGS BY SOURCE (Regular findings) ===
        story.append(PageBreak())
        story.append(Paragraph("🔎 FINDINGS BY SOURCE", subtitle_style))
        
        # Group regular findings by source
        regular_by_source = {}
        for f in regular_findings:
            source = f.source_name or "Unknown"
            if source not in regular_by_source:
                regular_by_source[source] = []
            regular_by_source[source].append(f)
        
        for source_name, count in Counter(f.source_name for f in regular_findings).most_common():
            story.append(Paragraph(f"{source_name} ({count} findings)", section_style))
            
            source_findings = [f for f in regular_findings if f.source_name == source_name][:10]
            
            findings_data = [['Type', 'Information', 'Confidence']]
            
            for finding in source_findings:
                # Truncate value
                value = finding.value[:80] + '...' if len(finding.value) > 80 else finding.value
                
                # Color code confidence
                conf = finding.confidence or 'low'
                
                findings_data.append([
                    finding.type,
                    value,
                    conf.upper()
                ])
            
            findings_table = Table(findings_data, colWidths=[1.5*inch, 3.5*inch, 1*inch])
            
            # Apply styles with confidence color coding
            table_style = [
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495E')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('ALIGN', (2, 0), (2, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('BACKGROUND', (0, 1), (-1, -1), colors.white),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8F9FA')]),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#BDC3C7')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
                ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]
            
            # Add confidence color coding
            for i, finding in enumerate(source_findings, start=1):
                conf = finding.confidence or 'low'
                if conf == 'high':
                    table_style.append(('BACKGROUND', (2, i), (2, i), colors.HexColor('#27AE60')))
                    table_style.append(('TEXTCOLOR', (2, i), (2, i), colors.whitesmoke))
                elif conf == 'medium':
                    table_style.append(('BACKGROUND', (2, i), (2, i), colors.HexColor('#F39C12')))
                    table_style.append(('TEXTCOLOR', (2, i), (2, i), colors.whitesmoke))
                else:
                    table_style.append(('BACKGROUND', (2, i), (2, i), colors.HexColor('#95A5A6')))
                    table_style.append(('TEXTCOLOR', (2, i), (2, i), colors.whitesmoke))
            
            findings_table.setStyle(TableStyle(table_style))
            story.append(findings_table)
            story.append(Spacer(1, 0.2*inch))
            
            if len(source_findings) < count:
                story.append(Paragraph(f"... and {count - len(source_findings)} more findings", body_style))
                story.append(Spacer(1, 0.1*inch))
        
        # === FOOTER ===
        story.append(Spacer(1, 0.5*inch))
        footer_style = ParagraphStyle(
            'Footer',
            parent=styles['Normal'],
            fontSize=8,
            textColor=colors.HexColor('#7F8C8D'),
            alignment=TA_CENTER
        )
        
        story.append(Paragraph("Generated by OSINT Profiler - Criminal Profiling Using OSINT", footer_style))
        story.append(Paragraph(f"Report ID: {suspect_id} | Confidential", footer_style))
        
        # Build PDF
        doc.build(story)
        
        print(f"[✓] PDF Report saved to: {output_path}")
        
        return output_path
    
    finally:
        db.close()
