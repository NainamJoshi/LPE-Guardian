"""Read-only inspection of systemd units and their referenced resources."""

from __future__ import annotations

import os
import pwd
import re
import shlex
import stat
from pathlib import Path

from utils.command_runner import run_command

UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
PROPERTY_NAMES = ("User", "Group", "ExecStart", "ExecStartPre", "ExecStartPost", "Environment", "EnvironmentFile", "WorkingDirectory", "LoadState", "ActiveState", "SubState")


def _parse_unit(path: Path) -> dict[str, list[str]]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}
    values: dict[str, list[str]] = {}
    section = ""
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        while line.endswith("\\") and index + 1 < len(lines):
            index += 1
            line = line[:-1] + lines[index].strip()
        index += 1
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
        elif section == "Service" and "=" in line:
            key, value = line.split("=", 1)
            if key in PROPERTY_NAMES:
                values.setdefault(key, []).append(value.strip())
    return values


def _nonroot_writable(info: os.stat_result) -> bool:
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
    return {
        "path": path,
        "owner_uid": info.st_uid,
        "owner": pwd.getpwuid(info.st_uid).pw_name if _has_user(info.st_uid) else str(info.st_uid),
        "group_gid": info.st_gid,
        "permissions": f"{mode:04o}",
        "file_type": "directory" if stat.S_ISDIR(info.st_mode) else "file",
        "writable_by_unprivileged": _nonroot_writable(info),
    }


def _has_user(uid: int) -> bool:
    try:
        pwd.getpwuid(uid)
        return True
    except KeyError:
        return False


def _referenced_paths(values: dict[str, list[str]]) -> set[str]:
    paths: set[str] = set()
    for key, entries in values.items():
        for value in entries:
            if key.startswith("ExecStart"):
                try:
                    tokens = shlex.split(value, posix=True)
                except ValueError:
                    tokens = value.split()
                if tokens:
                    command = tokens[0].lstrip("-@:+!:")
                    if command.startswith("/"):
                        paths.add(command)
                paths.update(re.findall(r"/[A-Za-z0-9_./@+-]+", value))
            if key in {"EnvironmentFile", "WorkingDirectory"}:
                for candidate in re.findall(r"(?:^|\s)-?(/[A-Za-z0-9_./@+:-]+)", value):
                    paths.add(candidate)
            if key == "Environment":
                for candidate in re.findall(r"(?:^|[=\s])(/[A-Za-z0-9_./@+-]+)", value):
                    paths.add(candidate)
    return paths


def _resource_ancestors(path: str) -> list[str]:
    paths = [os.path.abspath(path)]
    parent = os.path.dirname(paths[0])
    while parent and parent != paths[-1]:
        paths.append(parent)
        if parent == "/":
            break
        parent = os.path.dirname(parent)
    return paths


def _overlay_values(base: dict[str, list[str]], overlay: dict[str, list[str]]) -> dict[str, list[str]]:
    merged = {key: list(values) for key, values in base.items()}
    for key, entries in overlay.items():
        if key in {"User", "Group", "WorkingDirectory", "LoadState", "ActiveState", "SubState"}:
            merged[key] = entries[-1:]
        elif key.startswith("ExecStart"):
            for value in entries:
                if value == "":
                    merged[key] = []
                else:
                    merged.setdefault(key, []).append(value)
        else:
            merged.setdefault(key, []).extend(entries)
    return merged


def audit_services(unit_dirs=UNIT_DIRS) -> dict:
    findings: list[dict] = []
    errors: list[str] = []
    units: dict[str, tuple[dict[str, list[str]], str | None]] = {}
    unit_file_count = 0
    for directory in reversed(unit_dirs):
        try:
            entries = list(Path(directory).glob("*.service"))
            dropins = list(Path(directory).glob("*.service.d/*.conf"))
        except OSError as exc:
            errors.append(f"{directory}: {exc}")
            continue
        for path in entries:
            if path.is_symlink() or not path.is_file():
                continue
            unit_file_count += 1
            units[path.name] = (_parse_unit(path), str(path))
        for path in sorted(dropins):
            if path.is_symlink() or not path.is_file():
                continue
            unit_file_count += 1
            unit_name = path.parent.name[:-2]
            previous, previous_path = units.get(unit_name, ({}, None))
            units[unit_name] = (_overlay_values(previous, _parse_unit(path)), previous_path)

    systemctl = run_command(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"], timeout=8)
    systemctl_available = systemctl.available
    if not systemctl_available:
        errors.append("systemctl is unavailable; only static unit files can be reviewed")
    active_names: list[str] = []
    runtime: dict[str, dict[str, str]] = {}
    if systemctl.succeeded:
        for line in systemctl.stdout.splitlines():
            fields = line.split()
            if fields and fields[0].endswith(".service"):
                active_names.append(fields[0])
                runtime[fields[0]] = {
                    "load_state": fields[1] if len(fields) > 1 else "unknown",
                    "active_state": fields[2] if len(fields) > 2 else "unknown",
                    "sub_state": fields[3] if len(fields) > 3 else "unknown",
                }
    elif systemctl_available:
        errors.append(systemctl.stderr.strip() or "systemctl could not contact the system manager")

    root_services = 0
    root_service_names: list[str] = []
    checked_services = 0
    emitted: set[tuple[str, str]] = set()
    for unit_name in sorted(set(units) | set(active_names)):
        values, unit_path = units.get(unit_name, ({}, None))
        if not values and systemctl.succeeded:
            show = run_command(["systemctl", "show", unit_name, "--no-pager", "--property=" + ",".join(PROPERTY_NAMES)], timeout=5)
            if show.succeeded:
                for line in show.stdout.splitlines():
                    if "=" in line:
                        key, value = line.split("=", 1)
                        values.setdefault(key, []).append(value)
            else:
                errors.append(f"systemctl show {unit_name}: {show.stderr.strip() or show.returncode}")
        if not values and not unit_path:
            continue
        checked_services += 1
        user_values = values.get("User", [])
        runs_as_root = not user_values or user_values[-1] in {"", "root", "0"}
        if not runs_as_root:
            continue
        root_services += 1
        root_service_names.append(unit_name)
        resources: set[str] = set()
        if unit_path:
            resources.add(unit_path)
        resources.update(_referenced_paths(values))
        for resource in sorted(resources):
            for candidate in _resource_ancestors(resource):
                metadata = _metadata(candidate)
                if not metadata or not metadata["writable_by_unprivileged"]:
                    continue
                key = (unit_name, candidate)
                if key in emitted:
                    continue
                emitted.add(key)
                findings.append({
                    "module": "service_audit",
                    "category": "writable_root_service_resource",
                    "title": "Root service references a potentially unprivileged-writable resource",
                    "description": f"Service {unit_name} runs as root and references a resource whose ownership and mode permit a non-root account to write it.",
                    "resource": candidate,
                    "evidence": {"service": unit_name, "unit_file": unit_path, "runs_as": "root",
                                 "runtime": runtime.get(unit_name, {"active_state": "not_loaded"}),
                                 "referenced_resource": resource, "resource_metadata": metadata, "unit_properties": values},
                    "risk_context": "Confirm that the resource is actually consumed by the service and that ACLs, mount options or service sandboxing do not change the effective access.",
                    "remediation": "Restrict write access to the service executable, unit file, environment files and parent directories; use a dedicated unprivileged service account where possible.",
                })

        for environment in values.get("Environment", []):
            match = re.search(r"(?:^|\s)PATH=([^\s\"]+)", environment)
            if not match:
                continue
            for directory in match.group(1).split(":"):
                metadata = _metadata(directory)
                if metadata and metadata["writable_by_unprivileged"]:
                    findings.append({
                        "module": "service_audit",
                        "category": "writable_service_path",
                        "title": "Root service has an unprivileged-writable PATH directory",
                        "description": f"Service {unit_name} sets PATH to include a directory writable by a non-root account.",
                        "resource": directory,
                        "evidence": {"service": unit_name, "path": match.group(1), "directory_metadata": metadata},
                        "risk_context": "Risk depends on whether the service launches commands by name and on the effective systemd environment.",
                        "remediation": "Use a fixed, administrator-controlled PATH and remove writable directories from privileged service environments.",
                    })

    if not systemctl_available and not unit_file_count:
        status = "not_available"
    elif errors:
        status = "partially_completed"
    else:
        status = "completed"
    if not systemctl.succeeded and systemctl_available and not unit_file_count:
        status = "not_available"
    return {
        "status": status,
        "message": f"Inspected {checked_services} service definitions ({root_services} configured to run as root).",
        "findings": findings,
        "summary": {"services_checked": checked_services, "root_services": root_services,
                    "root_service_names": root_service_names,
                    "root_services_running": sum(runtime.get(name, {}).get("active_state") == "active" for name in root_service_names),
                    "unit_files_found": unit_file_count, "systemctl_available": systemctl_available, "errors": errors[:50]},
    }
