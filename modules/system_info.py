"""Read-only collection of host and current-account details."""

from __future__ import annotations

import os
import platform
import pwd
import grp
import socket
from pathlib import Path


def collect_system_info() -> dict:
    uid = os.getuid()
    gid = os.getgid()
    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        username = str(uid)
    try:
        primary_group = grp.getgrgid(gid).gr_name
    except KeyError:
        primary_group = str(gid)

    group_ids = sorted(set(os.getgroups()) | {gid})
    groups = []
    for group_id in group_ids:
        try:
            group_name = grp.getgrgid(group_id).gr_name
        except KeyError:
            group_name = str(group_id)
        groups.append({"gid": group_id, "name": group_name})

    try:
        distribution = platform.freedesktop_os_release() if hasattr(platform, "freedesktop_os_release") else {}
    except OSError:
        distribution = {}
    return {
        "username": username,
        "uid": uid,
        "gid": gid,
        "primary_group": primary_group,
        "groups": groups,
        "os": platform.system(),
        "distribution": distribution.get("NAME", "Unknown"),
        "distribution_id": distribution.get("ID", "unknown"),
        "distribution_version": distribution.get("VERSION_ID", "Unknown"),
        "kernel_version": platform.release(),
        "architecture": platform.machine(),
        "hostname": socket.gethostname(),
        "privilege_level": "root" if uid == 0 else "ordinary user",
        "is_root": uid == 0,
        "os_release_path": str(Path("/etc/os-release")),
    }
