"""Non-interactive inspection of sudo privileges and configuration metadata."""

from __future__ import annotations

import os
import pwd
import re
import stat
from pathlib import Path

from utils.command_runner import run_command

DANGEROUS_NAMES = {"bash", "sh", "dash", "zsh", "python", "python2", "python3", "perl", "ruby", "lua", "vim", "vi", "less", "more", "find", "awk", "tar", "nmap", "env"}


def _config_paths(initial: tuple[str, ...]) -> tuple[list[Path], list[str]]:
    paths: list[Path] = []
    errors: list[str] = []
    pending = [Path(value) for value in initial]
    seen: set[Path] = set()
    while pending:
        path = pending.pop(0)
        if path in seen:
            continue
        seen.add(path)
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        if stat.S_ISDIR(info.st_mode):
            try:
                for child in sorted(path.iterdir()):
                    if child.is_file() and not child.is_symlink():
                        pending.append(child)
            except OSError as exc:
                errors.append(f"{path}: {exc}")
            paths.append(path)
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        paths.append(path)
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        for line in content.splitlines():
            match = re.match(r"\s*#?include(dir)?\s+(\S+)", line, re.IGNORECASE)
            if match:
                included = Path(match.group(2))
                if included.is_absolute():
                    pending.append(included)
    return paths, errors


def _permission_finding(path: Path) -> dict | None:
    try:
        info = path.stat()
    except OSError:
        return None
    mode = stat.S_IMODE(info.st_mode)
    problems = []
    if info.st_uid != 0:
        problems.append("not owned by root")
    if mode & 0o022:
        problems.append("group- or world-writable")
    if not problems:
        return None
    try:
        owner = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        owner = str(info.st_uid)
    return {
        "module": "sudo_audit",
        "category": "sudoers_permissions",
        "title": "Sudoers configuration has unsafe ownership or permissions",
        "description": f"Sudo policy path is {' and '.join(problems)}.",
        "resource": str(path),
        "evidence": {"owner": owner, "owner_uid": info.st_uid, "permissions": f"{mode:04o}", "issues": problems},
        "risk_context": "Sudo policy integrity depends on root-controlled ownership and write permissions.",
        "remediation": "Restore root ownership and remove group/world write access; validate syntax with the distribution's sudoers validation tool during an administrator-managed change.",
    }


def _parse_privileges(output: str) -> list[dict]:
    rules: list[dict] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("Matching Defaults", "User ", "RunAsUsers", "RunAsGroups")):
            continue
        if not stripped.startswith("(") or ")" not in stripped:
            continue
        command_text = stripped.split(")", 1)[1].strip()
        nopasswd = bool(re.search(r"\bNOPASSWD\s*:", command_text, re.IGNORECASE))
        command_text = re.sub(r"\b(?:NOPASSWD|PASSWD)\s*:\s*", "", command_text, flags=re.IGNORECASE)
        for command in re.split(r"\s*,\s*", command_text):
            command = command.strip()
            if command:
                rules.append({"command": command, "nopasswd": nopasswd, "source": stripped})
    return rules


def audit_sudoers(config_paths=("/etc/sudoers", "/etc/sudoers.d")) -> dict:
    findings: list[dict] = []
    paths, errors = _config_paths(tuple(config_paths))
    for path in paths:
        finding = _permission_finding(path)
        if finding:
            findings.append(finding)

    result = run_command(["sudo", "-n", "-l"], timeout=8)
    rules = _parse_privileges(result.stdout) if result.succeeded else []
    if not result.succeeded:
        reason = result.stderr.strip() or ("sudo is unavailable" if not result.available else f"sudo -n -l exited with {result.returncode}")
        errors.append(f"Current privilege inspection: {reason}")
    for rule in rules:
        command = rule["command"]
        executable = command.split(None, 1)[0].split("=")[-1]
        name = Path(executable).name
        category = "sudo_unrestricted" if executable == "ALL" else ("sudo_nopasswd_interpreter" if name in DANGEROUS_NAMES else "sudo_privilege")
        if not rule["nopasswd"] and category == "sudo_privilege":
            continue
        findings.append({
            "module": "sudo_audit",
            "category": category,
            "title": "Sudo command authorization requires review",
            "description": f"The current account is authorized to run {command!r} through sudo{ ' without a password' if rule['nopasswd'] else '' }.",
            "resource": command,
            "evidence": {"command": command, "nopasswd": rule["nopasswd"], "sudo_listing": rule["source"]},
            "risk_context": "NOPASSWD is not inherently a vulnerability; impact depends on command scope, arguments, RunAs target and controls around the executable and its inputs.",
            "remediation": "Restrict rules to the smallest required command and RunAs scope; remove unnecessary wildcard or unrestricted authorizations and review command arguments.",
        })

    status = "completed" if not errors else ("partially_completed" if paths or rules else "permission_denied")
    if not paths and not config_paths and not result.available:
        status = "not_available"
    return {
        "status": status,
        "message": f"Inspected {len(paths)} sudoers paths and found {len(rules)} current-user command rules.",
        "findings": findings,
        "summary": {"config_paths_checked": len(paths), "rules_found": len(rules), "sudo_inspection_available": result.available, "errors": errors[:50]},
    }
