"""Read-only inventory of SUID and SGID regular files."""

from __future__ import annotations

import json
import os
import pwd
import grp
import stat
from pathlib import Path
from typing import Callable, Iterable

DATABASE_PATH = Path(__file__).resolve().parents[1] / "database" / "gtfobins.json"
EXCLUDED = {"/proc", "/sys", "/dev", "/run"}


def _name(database_path: Path) -> dict[str, dict]:
    try:
        payload = json.loads(database_path.read_text(encoding="utf-8"))
        return {entry["binary"]: entry for entry in payload.get("records", [])}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def _identity(uid: int, gid: int) -> tuple[str, str]:
    try:
        owner = pwd.getpwuid(uid).pw_name
    except KeyError:
        owner = str(uid)
    try:
        group = grp.getgrgid(gid).gr_name
    except KeyError:
        group = str(gid)
    return owner, group


def scan_suid_sgid(
    roots: Iterable[str | os.PathLike[str]] | None = None,
    reference_path: str | os.PathLike[str] = DATABASE_PATH,
    progress_callback: Callable[[int], None] | None = None,
) -> dict:
    """Find set-user-ID and set-group-ID regular files without following links.

    By default, filesystem boundaries below ``/`` are skipped and pseudo
    filesystems are excluded. Tests and callers may pass isolated roots.
    """
    roots = list(roots) if roots is not None else ["/"]
    references = _name(Path(reference_path))
    findings: list[dict] = []
    seen: set[str] = set()
    errors: list[str] = []
    visited = 0

    for root in roots:
        root = os.path.abspath(os.fspath(root))
        try:
            root_device = os.stat(root).st_dev
        except OSError as exc:
            errors.append(f"{root}: {exc}")
            continue

        def onerror(exc: OSError) -> None:
            errors.append(f"{exc.filename or root}: {exc.strerror or exc}")

        for current, directories, filenames in os.walk(root, topdown=True, followlinks=False, onerror=onerror):
            current = os.path.abspath(current)
            if root == "/" and (current in EXCLUDED or any(current.startswith(p + "/") for p in EXCLUDED)):
                directories[:] = []
                continue
            if os.path.realpath(root) == "/":
                kept = []
                for directory in directories:
                    path = os.path.join(current, directory)
                    try:
                        if os.stat(path, follow_symlinks=False).st_dev == root_device and not os.path.islink(path):
                            kept.append(directory)
                    except OSError as exc:
                        errors.append(f"{path}: {exc.strerror or exc}")
                directories[:] = kept

            for filename in filenames:
                path = os.path.abspath(os.path.join(current, filename))
                if path in seen:
                    continue
                seen.add(path)
                try:
                    info = os.lstat(path)
                except OSError as exc:
                    errors.append(f"{path}: {exc.strerror or exc}")
                    continue
                visited += 1
                if progress_callback and visited % 25000 == 0:
                    progress_callback(visited)
                if not stat.S_ISREG(info.st_mode) or not info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    continue
                owner, group = _identity(info.st_uid, info.st_gid)
                mode = stat.S_IMODE(info.st_mode)
                has_suid = bool(info.st_mode & stat.S_ISUID)
                has_sgid = bool(info.st_mode & stat.S_ISGID)
                executable = bool(mode & 0o111)
                kind = "+".join(label for label, enabled in (("SUID", has_suid), ("SGID", has_sgid)) if enabled)
                entry = references.get(filename)
                findings.append({
                    "module": "suid_sgid",
                    "category": "suid_gtfo_match" if entry and info.st_uid == 0 and has_suid and executable else "suid_inventory",
                    "title": f"{kind} executable discovered" if executable else f"{kind} bit found on non-executable file",
                    "description": f"A regular file has the {kind} permission bit set.",
                    "resource": path,
                    "evidence": {
                        "owner": owner,
                        "owner_uid": info.st_uid,
                        "group": group,
                        "group_gid": info.st_gid,
                        "permissions": f"{mode:04o}",
                        "type": kind,
                        "setuid": has_suid,
                        "setgid": has_sgid,
                        "executable": executable,
                        "gtfobins_match": bool(entry),
                        "gtfobins_capabilities": entry.get("capabilities", []) if entry else [],
                        "gtfobins_reference": entry.get("reference_url") if entry else None,
                    },
                    "risk_context": "A reference match is a lead for investigation, not proof of exploitability.",
                    "remediation": "Confirm the binary is required and vendor-managed; remove unnecessary SUID/SGID bits or restrict ownership and access using the distribution package defaults.",
                })

    status = "completed" if not errors else ("permission_denied" if not findings and not visited else "partially_completed")
    return {
        "status": status,
        "message": f"Inspected {visited} file entries; found {len(findings)} SUID/SGID files.",
        "findings": findings,
        "summary": {"files_inspected": visited, "suid_sgid_count": len(findings), "errors": errors[:50]},
    }
