"""Kernel inventory and distribution-package-aware CVE reference matching."""

from __future__ import annotations

import json
import platform
from pathlib import Path

from utils.command_runner import run_command

DATABASE_PATH = Path(__file__).resolve().parents[1] / "database" / "cve_database.json"


def _version_compare(left: str, operator: str, right: str) -> bool | None:
    """Use dpkg's Debian version semantics where available."""
    result = run_command(["dpkg", "--compare-versions", left, operator, right], timeout=3)
    if not result.available:
        return None
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    return None


def _version_is_affected(version: str, ranges) -> bool:
    if isinstance(ranges, str):
        ranges = [{"introduced": ranges}]
    if not isinstance(ranges, list):
        return False
    for entry in ranges:
        if isinstance(entry, str):
            entry = {"introduced": entry}
        if not isinstance(entry, dict):
            continue
        introduced = entry.get("introduced")
        fixed = entry.get("fixed")
        if introduced is None and fixed is None:
            continue
        lower_ok = True if introduced in (None, "0") else _version_compare(version, "ge", str(introduced))
        upper_ok = True if not fixed else _version_compare(version, "lt", str(fixed))
        if lower_ok is True and upper_ok is True:
            return True
    return False


def _package_matches(pattern: str, package: str) -> bool:
    return pattern == package or (pattern.endswith("*") and package.startswith(pattern[:-1]))


def audit_kernel(database_path: str | Path = DATABASE_PATH) -> dict:
    release = platform.release()
    architecture = platform.machine()
    try:
        os_release = platform.freedesktop_os_release() if hasattr(platform, "freedesktop_os_release") else {}
    except OSError:
        os_release = {}
    distro_id = os_release.get("ID", "unknown").lower()
    distro_version = os_release.get("VERSION_ID", "unknown")
    package_query = run_command(
        ["dpkg-query", "-W", "-f=${binary:Package}\\t${Version}\\n", "linux-image*"],
        timeout=8,
    )
    packages: list[dict] = []
    if package_query.succeeded:
        for line in package_query.stdout.splitlines():
            fields = line.split("\t", 1)
            if len(fields) == 2:
                packages.append({"name": fields[0], "version": fields[1]})

    errors: list[str] = []
    try:
        database = json.loads(Path(database_path).read_text(encoding="utf-8"))
        records = database.get("records", [])
    except (OSError, ValueError, TypeError) as exc:
        database = {"last_updated": None}
        records = []
        errors.append(f"CVE reference database could not be read: {exc}")

    findings: list[dict] = []
    for record in records:
        if not isinstance(record, dict) or not record.get("cve_id"):
            continue
        distributions = record.get("affected_distributions", [record.get("affected_distribution", "")])
        if isinstance(distributions, str):
            distributions = [distributions]
        if distributions and not any(distro_id == str(value).lower() for value in distributions if value):
            continue
        affected_releases = record.get("affected_distribution_versions", [])
        if isinstance(affected_releases, str):
            affected_releases = [affected_releases]
        if affected_releases and distro_version not in {str(value) for value in affected_releases}:
            continue
        package_patterns = record.get("affected_packages", [record.get("affected_package", "linux-image*")])
        if isinstance(package_patterns, str):
            package_patterns = [package_patterns]
        ranges = record.get("affected_versions", [])
        for package in packages:
            if not any(_package_matches(str(pattern), package["name"]) for pattern in package_patterns):
                continue
            if not _version_is_affected(package["version"], ranges):
                continue
            findings.append({
                "module": "kernel_audit",
                "category": "kernel_cve_match",
                "title": f"Kernel package may match {record['cve_id']}",
                "description": record.get("description", "A distribution package version matches a bundled advisory range."),
                "resource": package["name"],
                "evidence": {"cve_id": record["cve_id"], "package": package, "kernel_release": release,
                             "distribution": distro_id, "distribution_version": distro_version,
                             "affected_versions": ranges, "fixed_version": record.get("fixed_version"),
                             "severity": record.get("severity", "HIGH"),
                             "official_reference": record.get("official_reference"), "last_verified": record.get("last_verified")},
                "risk_context": "Package-version matches account for distribution packaging only when the advisory data is maintained and applicable to this release; verify with the distribution security tracker.",
                "remediation": record.get("remediation", "Install the vendor security update for the affected package and reboot if required."),
            })

    if not package_query.available:
        errors.append("dpkg-query is unavailable; Debian package versions could not be inspected")
    elif not package_query.succeeded:
        errors.append(package_query.stderr.strip() or f"dpkg-query exited with {package_query.returncode}")
    if not records:
        errors.append("No verified CVE records are bundled; kernel vulnerability status requires verification against official distribution advisories")

    status = "completed" if not errors else "partially_completed"
    return {
        "status": status,
        "message": f"Collected kernel {release} ({architecture}) and {len(packages)} installed kernel package records; matched {len(findings)} advisories.",
        "findings": findings,
        "summary": {
            "kernel_release": release,
            "architecture": architecture,
            "distribution": distro_id,
            "distribution_version": distro_version,
            "installed_kernel_packages": packages,
            "cve_records_loaded": len(records),
            "cve_database_last_updated": database.get("last_updated"),
            "kernel_status": "requires_verification" if not records or errors else "assessed_against_bundled_data",
            "errors": errors[:50],
        },
    }
