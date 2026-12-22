"""Generate human-readable text reports from a structured scan result."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from utils.logger import get_logger

DEFAULT_REPORT_DIR = Path(__file__).resolve().parents[1] / "reports"
LOGGER = get_logger("lpe_guardian.reports")


def _report_path(output_dir: str | Path | None, extension: str) -> Path:
    directory = Path(output_dir) if output_dir else DEFAULT_REPORT_DIR
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
    base = f"LPE_Guardian_Report_{stamp}"
    target = directory / f"{base}.{extension}"
    suffix = 1
    while target.exists():
        target = directory / f"{base}_{suffix:02d}.{extension}"
        suffix += 1
    return target


def render_txt_report(result: dict) -> str:
    system = result.get("system_info", {})
    modules = result.get("modules", {})
    findings = result.get("findings", [])
    severity = result.get("severity_breakdown", {})
    lines = [
        "=" * 78,
        "LPE GUARDIAN | Linux Privilege Escalation Security Audit",
        "=" * 78,
        f"Report generated: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Scan timestamp: {result.get('scan_timestamp', 'Unknown')}",
        f"Scan mode: {result.get('scan_mode', 'Unknown')}",
        f"Duration: {result.get('scan_duration_seconds', result.get('duration_seconds', 'Unknown'))} seconds",
        "",
        "SYSTEM INFORMATION",
        "-" * 78,
    ]
    for label, key in (
        ("Hostname", "hostname"), ("User", "username"), ("UID", "uid"), ("GID", "gid"),
        ("Privilege level", "privilege_level"), ("Distribution", "distribution"),
        ("Distribution version", "distribution_version"), ("Kernel", "kernel_version"),
        ("Architecture", "architecture"),
    ):
        lines.append(f"{label}: {system.get(key, 'Unavailable')}")
    groups = system.get("groups", [])
    lines.append("Groups: " + (", ".join(f"{g.get('name')} ({g.get('gid')})" for g in groups) if groups else "Unavailable"))

    lines.extend(["", "MODULE COMPLETION STATUS", "-" * 78])
    if modules:
        for name, module in modules.items():
            lines.append(f"{name}: {module.get('status', 'unknown')} — {module.get('message', '')}")
            summary = module.get("summary")
            if summary:
                lines.append("Summary details:")
                lines.append(json.dumps(summary, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        lines.append("No module status was recorded.")

    lines.extend(["", "SCAN SUMMARY", "-" * 78, f"Total findings: {result.get('total_findings', len(findings))}"])
    for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"{name}: {severity.get(name, 0)}")

    lines.extend(["", "DETAILED FINDINGS", "-" * 78])
    if not findings:
        lines.append("No findings were returned by the completed modules.")
    for index, finding in enumerate(findings, 1):
        lines.extend([
            "",
            f"[{index}] {finding.get('finding_id', 'N/A')} | {finding.get('severity', 'INFO')} | {finding.get('title', 'Finding')}",
            f"Module: {finding.get('module', 'unknown')}",
            f"Affected resource: {finding.get('affected_resource', 'N/A')}",
            f"Description: {finding.get('description', '')}",
            f"Risk explanation: {finding.get('risk_explanation', '')}",
            f"Context: {finding.get('risk_context', '')}",
            f"Confidence: {finding.get('confidence', 'unknown')}",
            f"Verification status: {finding.get('verification_status', 'unknown')}",
            "Evidence:",
            json.dumps(finding.get("evidence", {}), indent=2, ensure_ascii=False, sort_keys=True),
            f"Recommended remediation: {finding.get('recommended_remediation', '')}",
        ])
        if finding.get("reference"):
            lines.append(f"Reference: {finding['reference']}")

    lines.extend(["", "SCAN LIMITATIONS", "-" * 78])
    for limitation in result.get("limitations", []):
        lines.append(f"- {limitation}")
    lines.extend(["", "End of report.", ""])
    return "\n".join(lines)


def generate_txt_report(result: dict, output_dir: str | Path | None = None) -> Path:
    target = _report_path(output_dir, "txt")
    target.write_text(render_txt_report(result), encoding="utf-8")
    LOGGER.info("TXT report generated: %s", target)
    return target
