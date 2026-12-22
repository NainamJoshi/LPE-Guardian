"""Coordinates independent read-only audit modules and records scan metadata."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from core.risk_analyzer import analyze_findings, severity_breakdown
from modules.cron_audit import audit_cron
from modules.file_permissions import audit_file_permissions
from modules.kernel_audit import audit_kernel
from modules.service_audit import audit_services
from modules.sudo_audit import audit_sudoers
from modules.suid_sgid import scan_suid_sgid
from modules.system_info import collect_system_info
from utils.logger import get_logger

LOGGER = get_logger()


def _timestamp() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def run_scan(mode: str = "standard") -> dict:
    """Run all audit modules independently; failures do not stop later checks."""
    if mode not in {"standard", "full"}:
        raise ValueError("mode must be 'standard' or 'full'")
    started = time.monotonic()
    scan_timestamp = _timestamp()
    LOGGER.info("Scan started: mode=%s uid=%s", mode, os.getuid())
    print(f"[*] Starting {mode} scan at {scan_timestamp}", flush=True)

    modules: dict[str, dict] = {}
    system_info: dict = {}
    try:
        print("[*] Collecting system information", flush=True)
        system_info = collect_system_info()
        modules["system_info"] = {"status": "completed", "message": "System information collected", "summary": system_info, "finding_count": 0}
        LOGGER.info("Module completed: system_info")
    except Exception as exc:
        modules["system_info"] = {"status": "error", "message": str(exc), "summary": {}, "finding_count": 0}
        LOGGER.exception("Module failed: system_info")

    checks = (
        ("suid_sgid", "SUID/SGID discovery", lambda: scan_suid_sgid(
            progress_callback=lambda count: print(f"    inspected {count} filesystem entries", flush=True)
        )),
        ("file_permissions", "Sensitive file permissions", lambda: audit_file_permissions(
            progress_callback=lambda count: print(f"    inspected {count} sensitive-path entries", flush=True)
        )),
        ("service_audit", "Systemd services", audit_services),
        ("sudo_audit", "Sudo policy", audit_sudoers),
        ("cron_audit", "Cron jobs", audit_cron),
        ("kernel_audit", "Kernel advisory assessment", audit_kernel),
    )
    raw_findings: list[dict] = []
    for module_name, label, function in checks:
        print(f"[*] Running {label}", flush=True)
        LOGGER.info("Module started: %s", module_name)
        try:
            result = function()
            if not isinstance(result, dict):
                raise TypeError("module did not return a structured result")
            findings = result.get("findings", [])
            if not isinstance(findings, list):
                raise TypeError("module findings must be a list")
            raw_findings.extend(findings)
            modules[module_name] = {
                "status": result.get("status", "partially_completed"),
                "message": result.get("message", "No module summary provided"),
                "summary": result.get("summary", {}),
                "finding_count": len(findings),
            }
            LOGGER.info("Module completed: %s status=%s findings=%d", module_name, modules[module_name]["status"], len(findings))
        except Exception as exc:
            modules[module_name] = {"status": "error", "message": str(exc), "summary": {}, "finding_count": 0}
            LOGGER.exception("Module failed: %s", module_name)
            print(f"[!] {label} failed; continuing: {exc}", flush=True)

    findings = analyze_findings(raw_findings)
    duration = round(time.monotonic() - started, 3)
    result = {
        "project": "LPE Guardian",
        "version": "1.0.0",
        "scan_timestamp": scan_timestamp,
        "scan_mode": mode,
        "scan_duration_seconds": duration,
        "duration_seconds": duration,
        "system_info": system_info,
        "modules": modules,
        "findings": findings,
        "severity_breakdown": severity_breakdown(findings),
        "total_findings": len(findings),
        "limitations": [
            "This audit is read-only and does not establish exploitability; validate findings in operational context.",
            "Checks are limited by the current account's permissions. LPE Guardian never invokes sudo or requests credentials.",
            "The bundled kernel CVE reference database is empty pending verified, distribution-specific advisory data; kernel status may require manual verification.",
        ],
    }
    LOGGER.info("Scan completed: mode=%s duration=%.3f findings=%d", mode, duration, len(findings))
    print(f"[*] Scan complete: {len(findings)} findings in {duration:.2f} seconds", flush=True)
    return result
