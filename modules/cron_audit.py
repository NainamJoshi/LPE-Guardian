"""Read-only review of system and accessible user cron configuration."""

from __future__ import annotations

import grp
import os
import pwd
import shlex
import stat
from pathlib import Path
from typing import Iterable

from utils.command_runner import run_command

DEFAULT_PATHS = (
    "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
    "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs", "/var/spool/cron",
)


def _writable_by_nonroot(info: os.stat_result) -> bool:
    mode = stat.S_IMODE(info.st_mode)
    audit_uid = int(os.environ.get("SUDO_UID", os.getuid()))
    if mode & 0o002:
        if not (stat.S_ISDIR(info.st_mode) and mode & stat.S_ISVTX and info.st_uid != audit_uid):
            return True
    if audit_uid != 0 and info.st_uid == audit_uid and mode & 0o200:
        return True
    if audit_uid != 0 and mode & 0o020:
        try:
            account = pwd.getpwuid(audit_uid)
            return info.st_gid in os.getgrouplist(account.pw_name, account.pw_gid)
        except (KeyError, OSError):
            return False
    return False


def _metadata(path: str) -> dict | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    mode = stat.S_IMODE(info.st_mode)
    try:
        owner = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        owner = str(info.st_uid)
    try:
        group = grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        group = str(info.st_gid)
    file_type = "directory" if stat.S_ISDIR(info.st_mode) else "regular file" if stat.S_ISREG(info.st_mode) else "other"
    return {"path": path, "owner": owner, "owner_uid": info.st_uid, "group": group,
            "permissions": f"{mode:04o}", "file_type": file_type,
            "writable_by_unprivileged": _writable_by_nonroot(info)}


def _parse_line(line: str, system_format: bool, default_user: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", "MAILTO=", "SHELL=", "PATH=")):
        return None
    try:
        fields = shlex.split(stripped, comments=True)
    except ValueError:
        fields = stripped.split()
    if not fields or ("=" in fields[0] and not fields[0].startswith("/")):
        return None
    if fields[0].startswith("@"):
        user_index = 1 if system_format else -1
        if user_index >= len(fields):
            return None
        user = fields[user_index] if system_format else default_user
        command_index = user_index + 1 if system_format else 1
    else:
        user_index = 5 if system_format else -1
        if len(fields) <= (user_index if system_format else 5):
            return None
        user = fields[user_index] if system_format else default_user
        command_index = user_index + 1 if system_format else 5
    if command_index >= len(fields):
        return None
    return user, " ".join(fields[command_index:])


def _absolute_references(command: str) -> list[str]:
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    return list(dict.fromkeys(token for token in tokens if token.startswith("/") and not token.startswith("//")))


def _resource_ancestors(path: str) -> list[str]:
    paths = [os.path.abspath(path)]
    parent = os.path.dirname(paths[0])
    while parent and parent != paths[-1]:
        paths.append(parent)
        if parent == "/":
            break
        parent = os.path.dirname(parent)
    return paths


def audit_cron(paths: Iterable[str | os.PathLike[str]] | None = None, *, include_user_crontab: bool = True) -> dict:
    targets = [os.fspath(path) for path in (paths if paths is not None else DEFAULT_PATHS)]
    findings: list[dict] = []
    errors: list[str] = []
    configs: list[tuple[Path, bool, str | None]] = []
    seen: set[Path] = set()

    for target in targets:
        path = Path(target)
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        if stat.S_ISDIR(info.st_mode):
            try:
                children = sorted(path.iterdir())
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            for child in children:
                if child.is_symlink() or not child.is_file():
                    continue
                if child in seen:
                    continue
                seen.add(child)
                directory_job = path.name in {"cron.hourly", "cron.daily", "cron.weekly", "cron.monthly"}
                configs.append((child, not directory_job, "root" if directory_job else None))
        elif stat.S_ISREG(info.st_mode) and path not in seen:
            seen.add(path)
            configs.append((path, True, None))

    if include_user_crontab:
        result = run_command(["crontab", "-l"], timeout=5)
        if result.succeeded:
            try:
                current_user = pwd.getpwuid(os.getuid()).pw_name
            except KeyError:
                current_user = str(os.getuid())
            for number, line in enumerate(result.stdout.splitlines(), 1):
                parsed = _parse_line(line, False, current_user)
                if parsed:
                    user, command = parsed
                    _audit_job(findings, errors, user, command, f"current user's crontab:{number}", None)
        elif not result.available:
            errors.append("Current-user crontab inspection is unavailable: " + result.stderr)
        elif result.returncode not in (1,):
            errors.append(f"Current user's crontab: {result.stderr.strip() or result.returncode}")

    for config, system_format, forced_user in configs:
        if forced_user == "root" and not system_format:
            try:
                executable = bool(config.stat().st_mode & 0o111)
            except OSError:
                executable = False
            if executable:
                _audit_job(findings, errors, "root", str(config), str(config), str(config))
            continue
        try:
            text = config.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{config}: {exc}")
            continue
        config_metadata = _metadata(str(config))
        if system_format:
            for assignment in text.splitlines():
                assignment = assignment.strip()
                if not assignment.startswith("PATH="):
                    continue
                configured_path = assignment.split("=", 1)[1].strip().strip("\"'")
                for directory in configured_path.split(":"):
                    if not directory.startswith("/"):
                        continue
                    directory_metadata = _metadata(directory)
                    if directory_metadata and directory_metadata["writable_by_unprivileged"]:
                        findings.append({
                            "module": "cron_audit",
                            "category": "writable_cron_path",
                            "title": "System cron PATH contains a writable directory",
                            "description": "A system cron PATH includes a directory writable by the audited non-root account.",
                            "resource": directory,
                            "evidence": {"configuration": str(config), "path": configured_path, "directory_metadata": directory_metadata},
                            "risk_context": "This matters when a root cron command resolves an executable by name; verify the active cron environment and command behavior.",
                            "remediation": "Use an explicit administrator-controlled PATH and remove writable directories from system cron environments.",
                        })
        for line_number, line in enumerate(text.splitlines(), 1):
            if forced_user:
                user, command = forced_user, line.strip()
                if not command or command.startswith("#"):
                    continue
            else:
                parsed = _parse_line(line, system_format, "unknown")
                if not parsed:
                    continue
                user, command = parsed
            config_reference = str(config)
            if user == "root" and config_metadata and config_metadata["writable_by_unprivileged"]:
                findings.append({
                    "module": "cron_audit",
                    "category": "writable_root_cron_config",
                    "title": "Root cron configuration is writable by a non-root account",
                    "description": "A cron configuration containing a root job has metadata that permits non-root modification.",
                    "resource": config_reference,
                    "evidence": {"scheduled_user": user, "line_number": line_number, "configuration": config_metadata, "command": command},
                    "risk_context": "Confirm active cron discovery and effective ACLs; a writable config may allow scheduled command replacement.",
                    "remediation": "Set root ownership and remove untrusted write access from the cron file and its parent directory.",
                })
            _audit_job(findings, errors, user, command, f"{config}:{line_number}", str(config))

    unique: dict[tuple, dict] = {}
    for finding in findings:
        evidence = finding.get("evidence", {})
        key = (finding.get("category"), finding.get("resource"), evidence.get("schedule_source"), evidence.get("line_number"))
        unique[key] = finding
    findings = list(unique.values())
    status = "completed" if not errors else ("partially_completed" if configs else "permission_denied")
    if include_user_crontab and not configs and not result.available:
        status = "not_available"
    return {"status": status, "message": f"Inspected {len(configs)} cron configuration files; found {len(findings)} potential issues.",
            "findings": findings, "summary": {"cron_configs_checked": len(configs), "findings": len(findings), "errors": errors[:50]}}


def _audit_job(findings: list[dict], errors: list[str], user: str, command: str, source: str, configuration: str | None) -> None:
    del errors
    if user != "root":
        return
    for reference in _absolute_references(command):
        metadata = _metadata(reference)
        if not metadata or metadata["file_type"] != "regular file":
            continue
        for candidate in _resource_ancestors(reference):
            candidate_metadata = _metadata(candidate)
            if not candidate_metadata or not candidate_metadata["writable_by_unprivileged"]:
                continue
            findings.append({
                "module": "cron_audit",
                "category": "writable_root_cron_resource",
                "title": "Root cron job references a potentially unprivileged-writable resource",
                "description": "A root-scheduled command references a file or ancestor directory writable by the audited non-root account.",
                "resource": candidate,
                "evidence": {"scheduled_user": user, "schedule_source": source, "configuration": configuration,
                             "command": command, "referenced_file": reference, "resource_metadata": candidate_metadata,
                             "referenced_file_metadata": metadata},
                "risk_context": "Confirm the command's role and actual file resolution; ACLs, sticky directories, symlinks and job-specific restrictions can change impact.",
                "remediation": "Make the referenced script and every ancestor directory administrator-owned and non-writable by untrusted accounts; use absolute command paths.",
            })
