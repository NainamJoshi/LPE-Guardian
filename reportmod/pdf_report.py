"""Professional PDF report generation using ReportLab."""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

from utils.logger import get_logger

DEFAULT_REPORT_DIR = Path(__file__).resolve().parents[1] / "reports"
LOGGER = get_logger("lpe_guardian.reports")


def _report_path(output_dir: str | Path | None) -> Path:
    directory = Path(output_dir) if output_dir else DEFAULT_REPORT_DIR
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    target = directory / f"LPE_Guardian_Report_{stamp}.pdf"
    suffix = 1
    while target.exists():
        target = directory / f"LPE_Guardian_Report_{stamp}_{suffix:02d}.pdf"
        suffix += 1
    return target


def generate_pdf_report(result: dict, output_dir: str | Path | None = None) -> Path:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    target = _report_path(output_dir)
    generated = datetime.now().astimezone().isoformat(timespec="seconds")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=23,
                              leading=28, textColor=colors.HexColor("#12304A"), alignment=TA_CENTER, spaceAfter=8))
    styles.add(ParagraphStyle(name="CoverSub", parent=styles["Normal"], fontSize=11, leading=16,
                              textColor=colors.HexColor("#38566F"), alignment=TA_CENTER, spaceAfter=6))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading1"], fontSize=15, leading=19,
                              textColor=colors.HexColor("#12304A"), spaceBefore=8, spaceAfter=8))
    styles.add(ParagraphStyle(name="Subsection", parent=styles["Heading2"], fontSize=11, leading=14,
                              textColor=colors.HexColor("#205375"), spaceBefore=8, spaceAfter=5))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["BodyText"], fontSize=8.5, leading=12, spaceAfter=4))
    styles.add(ParagraphStyle(name="Evidence", parent=styles["Code"], fontName="Courier", fontSize=7, leading=9,
                              splitLongWords=1, spaceAfter=5))
    styles.add(ParagraphStyle(name="TableCell", parent=styles["BodyText"], fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading2"], fontSize=11, leading=14,
                              textColor=colors.HexColor("#12304A"), spaceAfter=4))

    def para(value, style="BodySmall"):
        safe = html.escape(str(value), quote=True).replace("\n", "<br/>")
        return Paragraph(safe or " ", styles[style])

    system = result.get("system_info", {})
    findings = result.get("findings", [])
    modules = result.get("modules", {})
    severity = result.get("severity_breakdown", {})
    doc = SimpleDocTemplate(str(target), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=20 * mm, title="LPE Guardian Security Audit",
                            author="LPE Guardian")
    story = [Spacer(1, 24 * mm), para("LPE GUARDIAN", "CoverTitle"),
             para("Linux Privilege Escalation Security Audit", "CoverSub"), Spacer(1, 8 * mm),
             para(f"Report generated: {generated}", "CoverSub"),
             para(f"Scan timestamp: {result.get('scan_timestamp', 'Unknown')} | Mode: {result.get('scan_mode', 'Unknown')}", "CoverSub"),
             para(f"Duration: {result.get('scan_duration_seconds', result.get('duration_seconds', 'Unknown'))} seconds", "CoverSub"),
             Spacer(1, 12 * mm)]

    story.append(para("System Information", "Section"))
    system_rows = [[para("Hostname", "TableCell"), para(system.get("hostname", "Unavailable"), "TableCell")],
                   [para("Current account", "TableCell"), para(f"{system.get('username', 'Unknown')} (UID {system.get('uid', '?')}, {system.get('privilege_level', 'unknown')})", "TableCell")],
                   [para("Groups", "TableCell"), para(", ".join(group.get("name", "?") for group in system.get("groups", [])) or "Unavailable", "TableCell")],
                   [para("Distribution", "TableCell"), para(f"{system.get('distribution', 'Unknown')} {system.get('distribution_version', '')}", "TableCell")],
                   [para("Kernel", "TableCell"), para(f"{system.get('kernel_version', 'Unknown')} ({system.get('architecture', 'Unknown')})", "TableCell")]]
    system_table = Table(system_rows, colWidths=(42 * mm, 130 * mm), hAlign="LEFT")
    system_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8F0F5")),
                                      ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C5D2DC")),
                                      ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 7),
                                      ("RIGHTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 6),
                                      ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story.extend([system_table, Spacer(1, 7 * mm), para("Scan Summary", "Section")])

    summary_rows = [[para("Severity", "TableCell"), para("Count", "TableCell")]]
    for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        summary_rows.append([para(name, "TableCell"), para(severity.get(name, 0), "TableCell")])
    summary_table = Table(summary_rows, colWidths=(45 * mm, 25 * mm), hAlign="LEFT")
    summary_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12304A")),
                                       ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                       ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C5D2DC")),
                                       ("ALIGN", (1, 0), (1, -1), "CENTER"),
                                       ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7F9")]),
                                       ("LEFTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 5),
                                       ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    story.append(summary_table)
    story.append(para(f"Total findings: {result.get('total_findings', len(findings))}", "BodySmall"))

    story.append(para("Module Results", "Section"))
    module_rows = [[para("Module", "TableCell"), para("Status", "TableCell"), para("Result", "TableCell")]]
    for name, module in modules.items():
        module_rows.append([para(name, "TableCell"), para(module.get("status", "unknown"), "TableCell"),
                            para(f"{module.get('message', '')} (findings: {module.get('finding_count', 0)})", "TableCell")])
    module_table = Table(module_rows, colWidths=(36 * mm, 34 * mm, 106 * mm), repeatRows=1, hAlign="LEFT")
    module_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12304A")),
                                      ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                      ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C5D2DC")),
                                      ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                      ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F7F9")]),
                                      ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                                      ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    story.append(module_table)

    story.extend([PageBreak(), para("Detailed Findings", "Section")])
    if not findings:
        story.append(para("No findings were returned by the completed modules."))
    for index, finding in enumerate(findings, 1):
        if index > 1:
            story.append(PageBreak())
        story.append(KeepTogether([
            para(f"{finding.get('finding_id', 'N/A')} | {finding.get('severity', 'INFO')}", "FindingTitle"),
            para(finding.get("title", "Finding"), "Subsection"),
            para(f"Module: {finding.get('module', 'unknown')}"),
            para(f"Affected resource: {finding.get('affected_resource', 'N/A')}"),
        ]))
        for label, key in (("Description", "description"), ("Risk explanation", "risk_explanation"),
                           ("Context", "risk_context"), ("Confidence", "confidence"),
                           ("Verification status", "verification_status"),
                           ("Recommended remediation", "recommended_remediation")):
            story.extend([para(f"{label}:" , "BodySmall"), para(finding.get(key, ""), "BodySmall")])
        evidence = json.dumps(finding.get("evidence", {}), indent=2, ensure_ascii=False, sort_keys=True)
        story.extend([para("Evidence:", "BodySmall"), para(evidence, "Evidence")])
        if finding.get("reference"):
            story.append(para(f"Reference: {finding['reference']}"))

    story.extend([PageBreak(), para("Scan Limitations", "Section")])
    for limitation in result.get("limitations", []):
        story.append(para(f"- {limitation}"))
    story.append(Spacer(1, 6 * mm))
    story.append(para("This report records observations from a read-only audit. Validate findings with system owners and distribution documentation before making changes."))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#C5D2DC"))
        canvas.line(18 * mm, 14 * mm, A4[0] - 18 * mm, 14 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#526777"))
        canvas.drawString(18 * mm, 9 * mm, f"LPE Guardian | Generated {generated}")
        canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    LOGGER.info("PDF report generated: %s", target)
    return target
