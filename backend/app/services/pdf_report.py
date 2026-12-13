from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import EmailScan
from app.services.geoip_service import GEOIP_DISCLAIMER

NAVY_DARK = colors.HexColor("#0B1120")
SLATE_BG = colors.HexColor("#F1F5F9")
BORDER_GRAY = colors.HexColor("#CBD5E1")
CYAN_ACCENT = colors.HexColor("#0284C7")
TEXT_DARK = colors.HexColor("#0F172A")
TEXT_MUTED = colors.HexColor("#475569")

CLASSIFICATION_COLORS = {
    "SAFE": colors.HexColor("#059669"),
    "SUSPICIOUS": colors.HexColor("#D97706"),
    "MALICIOUS": colors.HexColor("#DC2626"),
}


def _p(text: str | None, style: ParagraphStyle) -> Paragraph:
    safe_text = escape(str(text if text not in (None, "") else "N/A"))
    return Paragraph(safe_text.replace("\n", "<br/>"), style)


def generate_forensic_pdf(scan: EmailScan) -> bytes:
    """Generate a structured SOC Forensic Investigation PDF report for a scan."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"Forensic Report - {scan.investigation_id}",
        author="SentinelMail Threat Intelligence Platform",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Heading1"],
        fontSize=17,
        leading=21,
        textColor=colors.white,
        spaceAfter=2,
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#BAE6FD"),
    )
    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=11,
        leading=14,
        textColor=NAVY_DARK,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyTextClean",
        parent=styles["Normal"],
        fontSize=8.8,
        leading=12.5,
        textColor=TEXT_DARK,
    )
    cell_style = ParagraphStyle(
        "TableCell",
        parent=styles["Normal"],
        fontSize=8.2,
        leading=11,
        textColor=TEXT_DARK,
    )
    cell_bold = ParagraphStyle(
        "TableCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )
    muted_style = ParagraphStyle(
        "MutedNote",
        parent=styles["Normal"],
        fontSize=7.8,
        leading=10.5,
        textColor=TEXT_MUTED,
    )

    elements = []

    # Header Banner
    banner_data = [
        [
            Paragraph("SENTINELMAIL // EMAIL THREAT & FORENSIC INTELLIGENCE REPORT", title_style),
        ],
        [
            Paragraph(
                f"Investigation ID: {escape(scan.investigation_id)} &nbsp;&nbsp;|&nbsp;&nbsp; "
                f"Scan UTC: {scan.scanned_at.strftime('%Y-%m-%d %H:%M:%S')} &nbsp;&nbsp;|&nbsp;&nbsp; "
                f"Case Status: {escape(scan.case_status)}",
                subtitle_style,
            )
        ],
    ]
    banner_table = Table(banner_data, colWidths=[7.3 * inch])
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY_DARK),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (0, 0), 12),
                ("BOTTOMPADDING", (0, 1), (0, 1), 12),
            ]
        )
    )
    elements.append(banner_table)
    elements.append(Spacer(1, 10))

    # Verdict Summary Table
    badge_color = CLASSIFICATION_COLORS.get(scan.classification, CYAN_ACCENT)
    ml_text = (
        f"{round(scan.ml_probability * 100, 1)}%"
        if scan.ml_probability is not None
        else "N/A"
    )
    verdict_data = [
        [
            _p("RISK CLASSIFICATION", cell_bold),
            _p("COMPOSITE THREAT SCORE", cell_bold),
            _p("HEURISTIC SCORE", cell_bold),
            _p("ML PHISHING PROBABILITY", cell_bold),
        ],
        [
            Paragraph(f"<b>{escape(scan.classification)}</b>", ParagraphStyle("Badge", parent=cell_bold, textColor=badge_color, fontSize=11)),
            _p(f"{scan.threat_score} / 100", cell_bold),
            _p(f"{scan.heuristic_score} / 100", cell_style),
            _p(ml_text, cell_style),
        ],
    ]
    verdict_table = Table(verdict_data, colWidths=[1.825 * inch] * 4)
    verdict_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), SLATE_BG),
                ("GRID", (0, 0), (-1, -1), 0.6, BORDER_GRAY),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(verdict_table)

    # 1. Email Metadata
    elements.append(Paragraph("1. EMAIL METADATA & AUTHENTICATION POSTURE", section_style))
    auth = scan.auth_results_json or {}
    meta_rows = [
        [_p("Subject", cell_bold), _p(scan.subject or "(No subject)", cell_style)],
        [_p("From (Sender)", cell_bold), _p(f"{scan.sender_name or ''} <{scan.sender_email or 'Unknown'}>".strip(), cell_style)],
        [_p("Sender Domain", cell_bold), _p(scan.sender_domain or "Unknown", cell_style)],
        [_p("Recipient(s)", cell_bold), _p(scan.receiver_email or "Unspecified", cell_style)],
        [_p("Reply-To / Return-Path", cell_bold), _p(f"Reply-To: {scan.reply_to or 'N/A'} | Return-Path: {scan.return_path or 'N/A'}", cell_style)],
        [_p("Email Date / Message-ID", cell_bold), _p(f"{scan.email_date or 'N/A'} | {scan.message_id or 'N/A'}", cell_style)],
        [_p("Auth Checks", cell_bold), _p(f"SPF: {str(auth.get('spf', 'unknown')).upper()} | DKIM: {str(auth.get('dkim', 'unknown')).upper()} | DMARC: {str(auth.get('dmarc', 'unknown')).upper()}", cell_style)],
        [_p("Ingestion Source", cell_bold), _p(f"{scan.input_source} ({scan.filename or 'raw text'})", cell_style)],
    ]
    meta_table = Table(meta_rows, colWidths=[1.8 * inch, 5.5 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), SLATE_BG),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(meta_table)

    # 2. Evidence Summary
    elements.append(Paragraph("2. FORENSIC EVIDENCE SUMMARY", section_style))
    elements.append(_p(scan.evidence_summary, body_style))
    if scan.analyst_notes:
        elements.append(Spacer(1, 5))
        elements.append(_p(f"Analyst Notes: {scan.analyst_notes}", body_style))

    # 3. Threat Detection Findings
    elements.append(Paragraph("3. SUSPICIOUS INDICATORS & DETECTION FINDINGS", section_style))
    reasons = scan.detection_reasons_json or []
    if reasons:
        reason_rows = [[
            _p("Category", cell_bold),
            _p("Severity", cell_bold),
            _p("Pts", cell_bold),
            _p("Finding & Evidence", cell_bold),
        ]]
        for r in reasons:
            ev_line = f" Evidence: {r.get('evidence')}" if r.get("evidence") else ""
            reason_rows.append(
                [
                    _p(r.get("category"), cell_style),
                    _p(r.get("severity"), cell_bold),
                    _p(str(r.get("points", 0)), cell_style),
                    _p(f"{r.get('title')}: {r.get('detail')}{ev_line}", cell_style),
                ]
            )
        reason_table = Table(reason_rows, colWidths=[1.3 * inch, 0.85 * inch, 0.45 * inch, 4.7 * inch])
        reason_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), SLATE_BG),
                    ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(reason_table)
    else:
        elements.append(_p("No suspicious threat indicators were triggered during this inspection.", body_style))

    # 4. Extracted URLs
    elements.append(Paragraph("4. EXTRACTED URLS & LINK ANALYSIS", section_style))
    if scan.urls:
        url_rows = [[
            _p("URL", cell_bold),
            _p("Domain", cell_bold),
            _p("Risk", cell_bold),
            _p("Flags", cell_bold),
        ]]
        for u in scan.urls[:20]:
            flags_text = "; ".join(u.flags_json or []) or "No suspicious flags"
            url_rows.append(
                [
                    _p(u.url[:140], cell_style),
                    _p(u.domain or "N/A", cell_style),
                    _p(f"{u.risk_score}/100", cell_bold),
                    _p(flags_text, cell_style),
                ]
            )
        url_table = Table(url_rows, colWidths=[2.5 * inch, 1.4 * inch, 0.7 * inch, 2.7 * inch])
        url_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), SLATE_BG),
                    ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(url_table)
    else:
        elements.append(_p("No HTTP/HTTPS URLs were detected in the email content.", body_style))

    # 5. IP & GeoIP Intelligence
    elements.append(Paragraph("5. IP & GEOLOCATION INTELLIGENCE", section_style))
    elements.append(Paragraph(f"<i>Note: {escape(GEOIP_DISCLAIMER)}</i>", muted_style))
    elements.append(Spacer(1, 4))
    if scan.ips:
        ip_rows = [[
            _p("IP Address", cell_bold),
            _p("Header", cell_bold),
            _p("Scope / Status", cell_bold),
            _p("Approximate Location", cell_bold),
            _p("ISP / Coordinates", cell_bold),
        ]]
        for ip in scan.ips:
            if ip.lookup_status == "resolved":
                loc = ", ".join(p for p in [ip.city, ip.region, ip.country] if p) or "Location Not Available"
                coord = (
                    f"{ip.latitude:.4f}, {ip.longitude:.4f}"
                    if ip.latitude is not None and ip.longitude is not None
                    else "N/A"
                )
                isp_coord = f"{ip.isp or 'Unknown ISP'} | ({coord})"
            else:
                loc = "Location Not Available"
                isp_coord = ip.lookup_message or "N/A"
            scope = f"{'Public' if ip.is_public else 'Private/Reserved'} ({ip.lookup_status})"
            ip_rows.append(
                [
                    _p(ip.ip_address, cell_style),
                    _p(ip.source_header, cell_style),
                    _p(scope, cell_style),
                    _p(loc, cell_style),
                    _p(isp_coord, cell_style),
                ]
            )
        ip_table = Table(ip_rows, colWidths=[1.35 * inch, 1.15 * inch, 1.3 * inch, 1.6 * inch, 1.9 * inch])
        ip_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), SLATE_BG),
                    ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        elements.append(ip_table)
    else:
        elements.append(_p("No IP addresses were present in the inspected email headers.", body_style))

    # 6. Recommended Security Actions
    elements.append(Paragraph("6. RECOMMENDED SECURITY ACTIONS", section_style))
    for idx, act in enumerate(scan.recommended_actions_json or [], start=1):
        elements.append(_p(f"{idx}. {act}", body_style))
        elements.append(Spacer(1, 2))

    doc.build(elements)
    return buffer.getvalue()
