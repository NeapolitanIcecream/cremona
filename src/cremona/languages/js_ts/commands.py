from __future__ import annotations

import os
from pathlib import Path
import shlex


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


def command_error_excerpt(*parts: str, limit: int = 500) -> str:
    detail = "\n".join(part.strip() for part in parts if part and part.strip())
    return detail[:limit]
