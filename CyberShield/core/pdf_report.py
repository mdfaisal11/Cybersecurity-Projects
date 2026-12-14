"""
CyberShield Executive PDF Report Generator
Generates high-fidelity forensic PDF security audit reports using ReportLab.
"""

import io
from datetime import datetime
from typing import Dict, Any, List

def generate_pdf_report(
    posture_score: int,
    posture_grade: str,
    total_events: int,
    total_alerts: int,
    total_drops: int,
    mitigation_rate: float,
    quarantined_ips: int,
    ztna_drops: int,
    current_mode: str,
    rule_count: int,
    mitre_rows: List[Dict[str, Any]],
    quarantine_list: List[Dict[str, Any]],
    sensor_id: str = "CYBERSHIELD-GW-01"
) -> bytes:
    """
    Builds a professional executive cybersecurity audit PDF report.
    Returns bytes of the generated PDF document.
    """
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, HRFlowable
    )
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#0f172a'),
        spaceAfter=4
    )

    subtitle_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=14,
        textColor=colors.HexColor('#dc2626'),
        spaceAfter=12
    )

    section_heading = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#1e293b'),
        spaceBefore=14,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=12,
        textColor=colors.HexColor('#334155')
    )

    bold_body_style = ParagraphStyle(
        'BoldBody',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=9,
        leading=12,
        textColor=colors.HexColor('#0f172a')
    )

    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.white
    )

    table_cell_style = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor('#1e293b')
    )

    story = []

    # Title Banner
    story.append(Paragraph('<font color="#ef4444"><b>Cyber</b></font><font color="#22c55e"><b>Shield</b></font>', title_style))
    story.append(Paragraph("Executive Forensic Audit & Intrusion Prevention Report", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#dc2626'), spaceAfter=10))

    # Metadata Grid
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    meta_data = [
        [
            Paragraph("<b>Generated:</b> " + now_str, body_style),
            Paragraph(f"<b>Sensor Identifier:</b> {sensor_id}", body_style)
        ],
        [
            Paragraph(f"<b>Operational Mode:</b> {current_mode} (Inline Prevention)", body_style),
            Paragraph(f"<b>Active Signature Rules:</b> {rule_count} Signatures", body_style)
        ],
        [
            Paragraph("<b>Protected Subnet:</b> 192.168.20.0/24 (Zero Trust Micro-Segment)", body_style),
            Paragraph("<b>Classification:</b> Confidential / Cybersecurity Audit", body_style)
        ]
    ]
    t_meta = Table(meta_data, colWidths=[270, 270])
    t_meta.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#e2e8f0')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 5),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 10))

    # Section 1: Executive Posture & KPIs
    story.append(Paragraph("1. Executive Cyber Defense Posture & KPI Summary", section_heading))
    kpi_data = [
        [
            Paragraph("<b>Security Metric</b>", table_header_style),
            Paragraph("<b>Observed Telemetry Value</b>", table_header_style),
            Paragraph("<b>Operational Status</b>", table_header_style)
        ],
        [
            Paragraph("Cyber Posture Rating", table_cell_style),
            Paragraph(f"<b>{posture_score}/100</b>", table_cell_style),
            Paragraph(f"<b>{posture_grade}</b>", table_cell_style)
        ],
        [
            Paragraph("Network Packets Inspected", table_cell_style),
            Paragraph(f"{total_events:,}", table_cell_style),
            Paragraph("Traffic Stream Monitored", table_cell_style)
        ],
        [
            Paragraph("Intrusion Alerts Flagged", table_cell_style),
            Paragraph(f"{total_alerts:,}", table_cell_style),
            Paragraph("Signatures Matched", table_cell_style)
        ],
        [
            Paragraph("Attacks Mitigated (Inline Drops)", table_cell_style),
            Paragraph(f"<b>{total_drops:,}</b>", table_cell_style),
            Paragraph(f"<b>{mitigation_rate}% Mitigated</b>", table_cell_style)
        ],
        [
            Paragraph("Active Quarantined Threat Hosts", table_cell_style),
            Paragraph(f"{quarantined_ips}", table_cell_style),
            Paragraph("Kernel/Firewall Blocklist", table_cell_style)
        ],
        [
            Paragraph("Zero Trust Network Violations", table_cell_style),
            Paragraph(f"{ztna_drops:,}", table_cell_style),
            Paragraph("192.168.20.0/24 Micro-segment Protected", table_cell_style)
        ]
    ]
    t_kpi = Table(kpi_data, colWidths=[200, 160, 180])
    t_kpi.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0f172a')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('LEFTPADDING', (0,0), (-1,-1), 6),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(t_kpi)
    story.append(Spacer(1, 10))

    # Section 2: MITRE ATT&CK Matrix
    story.append(Paragraph("2. MITRE ATT&CK Enterprise Incident Mapping", section_heading))
    mitre_table_data = [
        [
            Paragraph("<b>Tactic</b>", table_header_style),
            Paragraph("<b>Technique</b>", table_header_style),
            Paragraph("<b>Observed Incidents</b>", table_header_style),
            Paragraph("<b>Enforced Mitigation Policy</b>", table_header_style),
            Paragraph("<b>Status</b>", table_header_style)
        ]
    ]
    for m in mitre_rows:
        mitre_table_data.append([
            Paragraph(m.get("MITRE Tactic", ""), table_cell_style),
            Paragraph(f"<b>{m.get('Technique ID', '')}</b>: {m.get('Technique Name', '')}", table_cell_style),
            Paragraph(str(m.get("Detected Incidents", 0)), table_cell_style),
            Paragraph(m.get("Enforced Mitigation Policy", ""), table_cell_style),
            Paragraph(f"<b>{m.get('Status', '')}</b>", table_cell_style)
        ])
    t_mitre = Table(mitre_table_data, colWidths=[95, 170, 70, 130, 75])
    t_mitre.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('LEFTPADDING', (0,0), (-1,-1), 5),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(t_mitre)
    story.append(Spacer(1, 10))

    # Section 3: Regulatory Compliance Verification
    story.append(Paragraph("3. Regulatory Compliance & Security Controls Matrix", section_heading))
    comp_table_data = [
        [
            Paragraph("<b>Standard</b>", table_header_style),
            Paragraph("<b>Control ID</b>", table_header_style),
            Paragraph("<b>Status</b>", table_header_style),
            Paragraph("<b>CyberShield Implementation & Enforcement</b>", table_header_style)
        ],
        [
            Paragraph("PCI-DSS v4.0", table_cell_style),
            Paragraph("Req 11.4 & 1.3", table_cell_style),
            Paragraph("<b>COMPLIANT</b>" if current_mode == "IPS" else "<b>PARTIAL</b>", table_cell_style),
            Paragraph("Inline packet inspection on eth0/eth1 dropping all intrusion signatures; 192.168.20.0/24 subnet isolated.", table_cell_style)
        ],
        [
            Paragraph("NIST SP 800-53", table_cell_style),
            Paragraph("SI-4 & SC-7", table_cell_style),
            Paragraph("<b>SATISFIED</b>", table_cell_style),
            Paragraph("Multi-threaded signature engine + rate limiters for SYN/HTTP flood + JA3/TLS handshake analysis.", table_cell_style)
        ],
        [
            Paragraph("ISO/IEC 27001", table_cell_style),
            Paragraph("A.8.16 & A.8.20", table_cell_style),
            Paragraph("<b>ALIGNED</b>", table_cell_style),
            Paragraph("EVE JSON structured event streaming and fast alert logging across all network flows.", table_cell_style)
        ],
        [
            Paragraph("Zero Trust (NIST SP 800-207)", table_cell_style),
            Paragraph("ZTNA Micro-segment", table_cell_style),
            Paragraph("<b>ENFORCED</b>", table_cell_style),
            Paragraph("Strict micro-segmentation dropping unauthorized access to LAN ports (23, 135, 445, 1433, 3306, 5432).", table_cell_style)
        ]
    ]
    t_comp = Table(comp_table_data, colWidths=[95, 80, 75, 290])
    t_comp.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('LEFTPADDING', (0,0), (-1,-1), 5),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(t_comp)
    story.append(Spacer(1, 10))

    # Section 4: Quarantined Attacker IP Ledger
    story.append(Paragraph("4. Active Quarantined Attacker IP Ledger", section_heading))
    if quarantine_list:
        q_table_data = [
            [
                Paragraph("<b>Host IP Address</b>", table_header_style),
                Paragraph("<b>Offense Classification</b>", table_header_style),
                Paragraph("<b>SID</b>", table_header_style),
                Paragraph("<b>Packets Dropped</b>", table_header_style),
                Paragraph("<b>TTL Remaining</b>", table_header_style)
            ]
        ]
        for q in quarantine_list:
            q_table_data.append([
                Paragraph(f"<b>{q.get('ip', '')}</b>", table_cell_style),
                Paragraph(str(q.get('reason', '')), table_cell_style),
                Paragraph(str(q.get('sid', '')), table_cell_style),
                Paragraph(str(q.get('drop_count', '')), table_cell_style),
                Paragraph(f"{q.get('seconds_remaining', 0)}s", table_cell_style)
            ])
        t_q = Table(q_table_data, colWidths=[100, 220, 60, 80, 80])
        t_q.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#dc2626')),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#cbd5e1')),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#e2e8f0')),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 5),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f8fafc')])
        ]))
        story.append(t_q)
    else:
        story.append(Paragraph("<i>No host IP addresses are currently placed under active quarantine lockdown.</i>", body_style))

    story.append(Spacer(1, 15))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cbd5e1'), spaceAfter=8))
    story.append(Paragraph("<i>Generated by CyberShield Console</i>", body_style))

    doc.build(story)
    return buf.getvalue()
