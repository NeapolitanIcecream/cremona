from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shlex
import subprocess


@dataclass(frozen=True)
class OptionalToolCompleted:
    completed: subprocess.CompletedProcess[str] | None
    error_reason: str


def resolve_optional_tool_command(
    *,
    configured_command: str,
    repo_root: Path,
    binary_name: str,
) -> tuple[list[str] | None, str]:
    if configured_command.strip():
        return (shlex.split(configured_command), "configured command")
    candidates = [repo_root / "node_modules" / ".bin" / binary_name]
    if os.name == "nt":
        candidates.append(repo_root / "node_modules" / ".bin" / f"{binary_name}.cmd")
    for candidate in candidates:
        if candidate.exists():
            return ([str(candidate)], "local node_modules/.bin")
    return (
        None,
        f"No configured {binary_name}_command and no local node_modules/.bin/{binary_name} found.",
    )


def run_optional_tool_command(
    command: list[str],
    *,
    cwd: Path,
) -> OptionalToolCompleted:
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return OptionalToolCompleted(
            completed=None,
            error_reason=f"Configured command not found: {command[0]}",
        )
    except OSError as exc:
        return OptionalToolCompleted(
            completed=None,
            error_reason=f"Could not run configured command {command[0]}: {exc}",
        )
    return OptionalToolCompleted(completed=completed, error_reason="")


def command_error_excerpt(*parts: str, limit: int = 500) -> str:
    detail = "\n".join(part.strip() for part in parts if part and part.strip())
    return detail[:limit]
