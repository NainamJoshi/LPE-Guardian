"""Context-aware checks for writable sensitive files and directories."""

from __future__ import annotations

import grp
import os
import pwd
import stat
from typing import Callable, Iterable

SENSITIVE_FILES = (
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
    "/etc/crontab",
)
SENSITIVE_TREES = (
    "/etc/sudoers.d", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
    "/etc/cron.weekly", "/etc/cron.monthly", "/etc/systemd/system",
    "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/home",
)


def _identity(info: os.stat_result) -> tuple[str, str]:
    try:
        owner = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        owner = str(info.st_uid)
    try:
        group = grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        group = str(info.st_gid)
    return owner, group


def _audited_user_can_write(info: os.stat_result, mode: int) -> bool:
    if mode & 0o002:
        return True
    audit_uid = int(os.environ.get("SUDO_UID", os.getuid()))
    if audit_uid == 0:
        return False
    if info.st_uid == audit_uid and mode & 0o200:
        return True
    if mode & 0o020:
        try:
            account = pwd.getpwuid(audit_uid)
            return info.st_gid in os.getgrouplist(account.pw_name, account.pw_gid)
        except (KeyError, OSError):
            return False
    return False


def audit_file_permissions(
    roots: Iterable[str | os.PathLike[str]] | None = None,
    progress_callback: Callable[[int], None] | None = None,
) -> dict:
    """Inspect known sensitive locations, or supplied isolated test roots."""
    if roots is None:
        targets = list(SENSITIVE_FILES + SENSITIVE_TREES)
    else:
        targets = [os.fspath(root) for root in roots]
    findings: list[dict] = []
    errors: list[str] = []
    seen: set[str] = set()
    visited = 0

    def inspect(path: str) -> None:
        nonlocal visited
        path = os.path.abspath(path)
        if path in seen:
            return
        seen.add(path)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return
        except OSError as exc:
            errors.append(f"{path}: {exc.strerror or exc}")
            return
        visited += 1
        if progress_callback and visited % 25000 == 0:
            progress_callback(visited)
        mode = stat.S_IMODE(info.st_mode)
        is_dir = stat.S_ISDIR(info.st_mode)
        if not (is_dir or stat.S_ISREG(info.st_mode)):
            return

        parent_info = None
        if path != "/":
            try:
                parent_info = os.stat(os.path.dirname(path), follow_symlinks=False)
            except OSError:
                pass
        parent_mode = stat.S_IMODE(parent_info.st_mode) if parent_info else 0
        parent_writable = bool(parent_mode & 0o002)
        parent_audited_user_writable = bool(parent_info and _audited_user_can_write(parent_info, parent_mode))
        owner, group = _identity(info)
        system_sensitive = any(path == prefix or path.startswith(prefix.rstrip("/") + "/") for prefix in (
            "/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"
        ))
        home_resource = path == "/home" or path.startswith("/home/")
        privileged_context = path.startswith(("/etc/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/"))
        world_write = bool(mode & 0o002)
        group_write = bool(mode & 0o020)
        owner_write = bool(mode & 0o200)
        unprivileged_can_write = _audited_user_can_write(info, mode)

        reasons: list[tuple[str, str]] = []
        if world_write and (roots is not None or system_sensitive):
            label = "World-writable sensitive directory" if is_dir else "World-writable sensitive file"
            reasons.append(("world_writable_sensitive", label))
        if world_write and roots is None and home_resource:
            label = "World-writable home directory" if is_dir else "World-writable file in a home directory"
            reasons.append(("world_writable_home", label))
        if group_write and (roots is not None or system_sensitive) and not is_dir:
            reasons.append(("group_writable_sensitive", "Group-writable sensitive file"))
        if privileged_context and not is_dir and owner_write and info.st_uid != 0:
            reasons.append(("nonroot_owned_privileged_file", "Non-root-owned file in a privileged path"))
        if privileged_context and not is_dir and unprivileged_can_write and (path.endswith((".sh", ".py", ".pl")) or "/systemd/" in path or "/cron" in path):
            reasons.append(("writable_privileged_script", "Writable script or configuration in a privileged path"))
        if path in SENSITIVE_FILES and info.st_uid != 0:
            reasons.append(("incorrect_sensitive_owner", "Sensitive system file is not owned by root"))
        if parent_audited_user_writable and (privileged_context or roots is not None) and not is_dir:
            reasons.append(("writable_parent", "Sensitive file has a parent directory writable by the audited user"))

        for category, title in reasons:
            findings.append({
                "module": "file_permissions",
                "category": category,
                "title": title,
                "description": "File metadata indicates a permission or ownership condition that may allow an unprivileged account to alter a security-sensitive resource.",
                "resource": path,
                "evidence": {
                    "owner": owner,
                    "owner_uid": info.st_uid,
                    "group": group,
                    "group_gid": info.st_gid,
                    "permissions": f"{mode:04o}",
                    "file_type": "directory" if is_dir else "regular file",
                    "world_writable": world_write,
                    "group_writable": group_write,
                    "owner_writable": owner_write,
                    "parent_world_writable": parent_writable,
                    "parent_writable_by_audited_user": parent_audited_user_writable,
                    "potential_unprivileged_write": unprivileged_can_write,
                },
                "risk_context": "Permission bits alone do not prove a usable attack path; consider sticky bits, ACLs, mount options, process context and the resource's actual use.",
                "remediation": "Restore distribution-appropriate root ownership and restrictive permissions; remove unnecessary write access and review ACLs and parent-directory permissions.",
            })

    for target in targets:
        if os.path.isdir(target) and not os.path.islink(target):
            def onerror(exc: OSError) -> None:
                errors.append(f"{exc.filename or target}: {exc.strerror or exc}")

            inspect(target)
            for current, directories, filenames in os.walk(target, topdown=True, followlinks=False, onerror=onerror):
                directories[:] = [name for name in directories if not os.path.islink(os.path.join(current, name))]
                for name in directories + filenames:
                    inspect(os.path.join(current, name))
        else:
            inspect(target)

    status = "completed" if not errors else ("permission_denied" if not visited else "partially_completed")
    return {
        "status": status,
        "message": f"Inspected {visited} file-system entries; identified {len(findings)} permission concerns.",
        "findings": findings,
        "summary": {"entries_inspected": visited, "permission_findings": len(findings), "errors": errors[:50]},
    }
