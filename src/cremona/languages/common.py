from __future__ import annotations

from pathlib import Path

from cremona.python_tools.engine import is_excluded, relative_path


def resolve_scope_target(*, repo_root: Path, target: str) -> Path:
    candidate = Path(target)
    resolved = candidate if candidate.is_absolute() else (repo_root / candidate)
    resolved = resolved.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Scope target does not exist: {target}")
    return resolved


def collect_files_by_extensions(
    *,
    repo_root: Path,
    targets: list[str],
    exclude_patterns: tuple[str, ...],
    extensions: tuple[str, ...],
    extra_exclude_patterns: tuple[str, ...] = (),
) -> list[Path]:
    files: dict[str, Path] = {}
    all_excludes = exclude_patterns + extra_exclude_patterns
    normalized_extensions = tuple(extension.lower() for extension in extensions)
    for target in targets:
        resolved = resolve_scope_target(repo_root=repo_root, target=target)
        _collect_target_by_extensions(
            files=files,
            repo_root=repo_root,
            resolved=resolved,
            exclude_patterns=all_excludes,
            extensions=normalized_extensions,
        )
    return [files[key] for key in sorted(files)]


def _collect_target_by_extensions(
    *,
    files: dict[str, Path],
    repo_root: Path,
    resolved: Path,
    exclude_patterns: tuple[str, ...],
    extensions: tuple[str, ...],
) -> None:
    if is_excluded(path=resolved, repo_root=repo_root, patterns=exclude_patterns):
        return
    if resolved.is_file():
        _record_file_by_extension(
            files=files,
            repo_root=repo_root,
            path=resolved,
            extensions=extensions,
        )
        return
    for path in resolved.rglob("*"):
        if not path.is_file():
            continue
        if is_excluded(path=path, repo_root=repo_root, patterns=exclude_patterns):
            continue
        _record_file_by_extension(
            files=files,
            repo_root=repo_root,
            path=path.resolve(),
            extensions=extensions,
        )


def _record_file_by_extension(
    *,
    files: dict[str, Path],
    repo_root: Path,
    path: Path,
    extensions: tuple[str, ...],
) -> None:
    if path.suffix.lower() not in extensions:
        return
    files[relative_path(path, repo_root)] = path
