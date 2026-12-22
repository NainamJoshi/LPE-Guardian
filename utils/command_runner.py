"""Safe wrapper for read-only system commands."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    available: bool = True
    timed_out: bool = False

    @property
    def succeeded(self) -> bool:
        return self.available and not self.timed_out and self.returncode == 0


def run_command(
    command: Sequence[str], *, timeout: float = 5.0
) -> CommandResult:
    """Run a command without a shell and return captured output and status.

    This helper never raises for expected command failures such as a missing
    executable, denied access, a timeout, or a non-zero exit code. Callers can
    inspect ``succeeded`` and ``returncode`` explicitly.
    """
    argv = tuple(str(part) for part in command)
    if not argv:
        return CommandResult(argv, None, "", "No command specified", available=False)
    if shutil.which(argv[0]) is None:
        return CommandResult(argv, None, "", f"Command not found: {argv[0]}", available=False)
    try:
        completed = subprocess.run(
            argv,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        return CommandResult(argv, completed.returncode, completed.stdout, completed.stderr)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandResult(argv, None, stdout, stderr or f"Timed out after {timeout:g} seconds", timed_out=True)
    except PermissionError as exc:
        return CommandResult(argv, None, "", str(exc))
    except OSError as exc:
        return CommandResult(argv, None, "", str(exc))
