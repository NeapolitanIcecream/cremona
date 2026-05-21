from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from cremona.python_tools.engine import relative_path


@dataclass(frozen=True)
class JsTsScopeLookup:
    repo_root: Path
    allowed_rel_paths: frozenset[str]
    rel_paths_by_basename: dict[str, tuple[str, ...]]

    @classmethod
    def from_files(cls, *, repo_root: Path, files: list[Path]) -> JsTsScopeLookup:
        rel_paths = [relative_path(path, repo_root) for path in files]
        grouped: dict[str, list[str]] = defaultdict(list)
        for rel_path in rel_paths:
            grouped[Path(rel_path).name].append(rel_path)
        return cls(
            repo_root=repo_root,
            allowed_rel_paths=frozenset(rel_paths),
            rel_paths_by_basename={
                name: tuple(sorted(values)) for name, values in grouped.items()
            },
        )


def resolve_reported_path(reported: str, lookup: JsTsScopeLookup) -> str | None:
    candidates = _candidate_reported_paths(reported, lookup)
    if len(candidates) == 1:
        return candidates[0]
    return None


def _candidate_reported_paths(
    reported: str,
    lookup: JsTsScopeLookup,
) -> tuple[str, ...]:
    reported_path = Path(str(reported))
    if reported_path.is_absolute():
        rel_path = relative_path(reported_path, lookup.repo_root)
        return (rel_path,) if rel_path in lookup.allowed_rel_paths else ()
    rel_candidate = reported_path.as_posix()
    if rel_candidate in lookup.allowed_rel_paths:
        return (rel_candidate,)
    parts = reported_path.parts
    if parts:
        suffix_matches = tuple(
            sorted(
                rel_path
                for rel_path in lookup.allowed_rel_paths
                if Path(rel_path).parts[-len(parts) :] == parts
            )
        )
        if suffix_matches:
            return suffix_matches
    repo_candidate = relative_path(lookup.repo_root / reported_path, lookup.repo_root)
    if repo_candidate in lookup.allowed_rel_paths:
        return (repo_candidate,)
    basename_matches = lookup.rel_paths_by_basename.get(reported_path.name, ())
    if len(basename_matches) == 1:
        return basename_matches
    return ()
