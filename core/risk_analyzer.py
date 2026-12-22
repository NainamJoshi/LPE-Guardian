"""Central, transparent severity and confidence assignment for scanner findings."""

from __future__ import annotations

import hashlib
import json

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _classify(raw: dict) -> tuple[str, str, str, str]:
    category = raw.get("category", "unknown")
    evidence = raw.get("evidence", {})
    verification = "observed"
    confidence = "medium"
    explanation = "The scanner observed a configuration condition that should be reviewed in its operational context."

    if category in {"world_writable_sensitive", "writable_root_cron_config"}:
        resource = raw.get("resource", "")
        if resource in {"/etc/passwd", "/etc/shadow", "/etc/sudoers"} or category == "writable_root_cron_config":
            severity, confidence = "CRITICAL", "high"
        else:
            severity, confidence = "HIGH", "high"
        verification = "requires_verification"
        explanation = "A sensitive resource or root-scheduled policy appears writable by a non-root account; confirm effective ACLs and active use before treating it as exploitable."
    elif category == "world_writable_home":
        severity, confidence, verification = "LOW", "high", "requires_verification"
        explanation = "A home-directory resource is world-writable. This can weaken user data integrity, but its relevance to privilege escalation depends on whether a privileged process consumes it."
    elif category in {"writable_root_service_resource", "writable_root_cron_resource", "writable_privileged_script", "writable_service_path", "writable_cron_path"}:
        severity, confidence, verification = "HIGH", "medium", "requires_verification"
        explanation = "A root execution path references a resource with write access available to a non-root account; exploitability depends on actual execution and access controls."
    elif category in {"group_writable_sensitive", "nonroot_owned_privileged_file", "writable_parent"}:
        severity, confidence, verification = "MEDIUM", "medium", "requires_verification"
        explanation = "The observed ownership or write bit may allow changes to a sensitive resource, depending on group membership, parent controls and how the resource is used."
    elif category == "incorrect_sensitive_owner":
        severity, confidence, verification = "HIGH", "high", "requires_verification"
        explanation = "A critical system file is not owned by root, which weakens the integrity boundary even when its current mode is restrictive."
    elif category == "suid_gtfo_match":
        severity, confidence, verification = "HIGH", "low", "requires_verification"
        explanation = "A root-owned SUID binary name appears in the reference list; the name match does not prove that this build or invocation permits privilege escalation."
    elif category == "suid_inventory":
        severity = "MEDIUM" if evidence.get("executable", True) and evidence.get("owner_uid") == 0 and evidence.get("setuid", evidence.get("type", "").startswith("SUID")) else "LOW"
        confidence, verification = "medium", "requires_verification"
        explanation = "SUID/SGID metadata was observed. Such bits can be intentional; review the binary's purpose, package integrity and vendor defaults."
    elif category == "sudoers_permissions":
        issues = evidence.get("issues", [])
        try:
            writable_mode = int(evidence.get("permissions", "0"), 8) & 0o022
        except ValueError:
            writable_mode = 0
        severity = "CRITICAL" if "group- or world-writable" in issues and writable_mode else "HIGH"
        confidence, verification = "high", "requires_verification"
        explanation = "Sudo policy ownership or mode does not match the expected root-controlled, non-writable configuration boundary."
    elif category == "sudo_unrestricted":
        severity = "HIGH" if evidence.get("nopasswd") else "MEDIUM"
        confidence, verification = "high", "requires_verification"
        explanation = "The account has an unrestricted sudo command authorization; password requirements and intended administrative role affect the practical risk."
    elif category == "sudo_nopasswd_interpreter":
        severity = "HIGH" if evidence.get("nopasswd") else "MEDIUM"
        confidence, verification = "medium", "requires_verification"
        explanation = "A password-free authorization for a general-purpose interpreter or utility may allow broad actions in the configured RunAs context; review the exact rule and arguments."
    elif category == "sudo_privilege":
        severity, confidence, verification = "MEDIUM", "medium", "requires_verification"
        explanation = "A sudo authorization was observed. Determine whether its command, arguments and target identity exceed the account's intended role."
    elif category == "kernel_cve_match":
        severity = str(evidence.get("severity", "HIGH")).upper()
        if severity not in SEVERITIES:
            severity = "HIGH"
        confidence, verification = "medium", "requires_verification"
        explanation = "The installed distribution package version matched bundled advisory metadata; verify the advisory's release scope and fixed-version status with the vendor."
    elif category == "unknown":
        severity, confidence, verification = "INFO", "low", "requires_verification"

    return severity, explanation, confidence, verification


def analyze_findings(raw_findings: list[dict]) -> list[dict]:
    """Normalize, classify and de-duplicate raw module output."""
    normalized: dict[tuple[str, str, str], dict] = {}
    for raw in raw_findings:
        severity, explanation, confidence, verification = _classify(raw)
        identity = {
            "module": raw.get("module", "unknown"),
            "category": raw.get("category", "unknown"),
            "resource": raw.get("resource", ""),
            "title": raw.get("title", "Finding"),
        }
        finding_id = "LPE-" + hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:10].upper()
        finding = {
            "finding_id": finding_id,
            "module": identity["module"],
            "title": identity["title"],
            "description": raw.get("description", ""),
            "affected_resource": identity["resource"],
            "severity": severity,
            "evidence": raw.get("evidence", {}),
            "risk_explanation": explanation,
            "risk_context": raw.get("risk_context", ""),
            "confidence": confidence,
            "recommended_remediation": raw.get("remediation", "Review and remediate according to system policy."),
            "verification_status": verification,
            "reference": raw.get("reference"),
        }
        key = (finding["module"], raw.get("category", "unknown"), finding["affected_resource"])
        existing = normalized.get(key)
        if existing is None or SEVERITIES.index(severity) < SEVERITIES.index(existing["severity"]):
            normalized[key] = finding
    return sorted(normalized.values(), key=lambda item: (SEVERITIES.index(item["severity"]), item["module"], item["affected_resource"]))


def severity_breakdown(findings: list[dict]) -> dict[str, int]:
    return {severity: sum(item.get("severity") == severity for item in findings) for severity in SEVERITIES}
