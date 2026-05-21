from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
import tempfile
from typing import Any

from cremona.core import routing as _routing
from cremona.core.models import (
    AuditConfig,
    HotspotSignal,
    RefactorAuditRunRequest,
    ToolAvailability,
)
from cremona.languages.base import LanguageScope, LanguageToolResult, ToolTracker
from cremona.python_tools.engine import (
    ScopeLookup,
    collect_python_files,
    parse_complexipy_findings,
    parse_lizard_findings,
    parse_ruff_findings,
    parse_vulture_candidates,
    run_command,
)


@dataclass(frozen=True)
class PythonAuditAdapter:
    language: str = "python"
    default_extensions: tuple[str, ...] = (".py",)

    def collect_files(
        self,
        *,
        repo_root: Path,
        targets: list[str],
        exclude_patterns: tuple[str, ...],
    ) -> list[Path]:
        return collect_python_files(
            repo_root=repo_root,
            targets=targets,
            exclude_patterns=exclude_patterns,
        )

    def build_lookup(self, *, repo_root: Path, files: list[Path]) -> ScopeLookup:
        return ScopeLookup.from_files(
            repo_root=repo_root,
            files=files,
            ignored_decorators=_routing.get_active_profile().dead_code_ignored_decorators,
        )

    def run_tools(
        self,
        *,
        scope: LanguageScope,
        request: RefactorAuditRunRequest,
        track_tool: ToolTracker | None = None,
    ) -> LanguageToolResult:
        tracker = track_tool or (lambda _name: nullcontext())
        file_args = [str(path) for path in scope.files]
        raw_dir = request.out_dir / "raw"
        lookup = _require_python_lookup(scope.lookup)
        with tracker("ruff"):
            ruff_signals = _run_ruff_audit(
                file_args=file_args,
                raw_dir=raw_dir,
                lookup=lookup,
                config=request.config,
            )
        with tracker("lizard"):
            lizard_signals = _run_lizard_audit(
                file_args=file_args,
                raw_dir=raw_dir,
                lookup=lookup,
                config=request.config,
            )
        with tracker("complexipy"):
            complexipy_signals = _run_complexipy_audit(
                file_args=file_args,
                raw_dir=raw_dir,
                lookup=lookup,
                config=request.config,
            )
        with tracker("vulture"):
            dead_code_candidates = _run_vulture_audit(
                file_args=file_args,
                raw_dir=raw_dir,
                lookup=lookup,
                config=request.config,
            )
        return LanguageToolResult(
            language=self.language,
            hotspot_signals=ruff_signals + lizard_signals + complexipy_signals,
            dead_code_candidates=dead_code_candidates,
            availability=(
                ToolAvailability(
                    tool="ruff",
                    language=self.language,
                    status="available",
                    reason=f"scanned {len(scope.files)} files",
                ),
                ToolAvailability(
                    tool="lizard",
                    language=self.language,
                    status="available",
                    reason=f"scanned {len(scope.files)} files",
                ),
                ToolAvailability(
                    tool="complexipy",
                    language=self.language,
                    status="available",
                    reason=f"scanned {len(scope.files)} files",
                ),
                ToolAvailability(
                    tool="vulture",
                    language=self.language,
                    status="available",
                    reason=f"scanned {len(scope.files)} files",
                ),
            ),
        )


def _require_python_lookup(lookup: Any) -> ScopeLookup:
    if not isinstance(lookup, ScopeLookup):
        raise TypeError("Python audit adapter requires a ScopeLookup.")
    return lookup


def _run_ruff_audit(
    *,
    file_args: list[str],
    raw_dir: Path,
    lookup: ScopeLookup,
    config: AuditConfig,
) -> list[HotspotSignal]:
    completed = run_command(
        [
            "ruff",
            "check",
            *file_args,
            "--select",
            "C90",
            "--output-format",
            "json",
        ],
        cwd=config.repo_root,
        allowed_returncodes={0, 1},
    )
    raw_path = raw_dir / "ruff.json"
    raw_path.write_text(completed.stdout or "[]", encoding="utf-8")
    return parse_ruff_findings(
        raw_text=completed.stdout,
        lookup=lookup,
        config=config,
    )


def _run_lizard_audit(
    *,
    file_args: list[str],
    raw_dir: Path,
    lookup: ScopeLookup,
    config: AuditConfig,
) -> list[HotspotSignal]:
    completed = run_command(
        ["lizard", *file_args, "-l", "python", "--csv"],
        cwd=config.repo_root,
        allowed_returncodes={0, 1},
    )
    raw_path = raw_dir / "lizard.csv"
    raw_path.write_text(completed.stdout, encoding="utf-8")
    return parse_lizard_findings(
        raw_text=completed.stdout,
        lookup=lookup,
        config=config,
    )


def _run_complexipy_audit(
    *,
    file_args: list[str],
    raw_dir: Path,
    lookup: ScopeLookup,
    config: AuditConfig,
) -> list[HotspotSignal]:
    raw_path = raw_dir / "complexipy.json"
    with tempfile.TemporaryDirectory(
        dir=raw_dir,
        prefix="complexipy-run-",
    ) as complexipy_temp_dir:
        temp_dir_path = Path(complexipy_temp_dir)
        completed = run_command(
            [
                "complexipy",
                *file_args,
                "--max-complexity-allowed",
                str(config.complexipy.warning_min - 1),
                "--output-format",
                "json",
                "--color",
                "no",
            ],
            cwd=temp_dir_path,
            allowed_returncodes={0, 1},
        )
        generated = list(temp_dir_path.glob("*.json"))
        if not generated:
            raise RuntimeError(
                "complexipy did not emit a JSON report. "
                + (completed.stderr.strip() or completed.stdout.strip())
            )
        latest = max(generated, key=lambda path: path.stat().st_mtime_ns)
        raw_path.write_text(
            latest.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    return parse_complexipy_findings(
        raw_text=raw_path.read_text(encoding="utf-8"),
        lookup=lookup,
        config=config,
    )


def _run_vulture_audit(
    *,
    file_args: list[str],
    raw_dir: Path,
    lookup: ScopeLookup,
    config: AuditConfig,
) -> list[dict[str, Any]]:
    completed = run_command(
        [
            "vulture",
            *file_args,
            "--min-confidence",
            str(config.vulture.review_candidate_min),
        ],
        cwd=config.repo_root,
        allowed_returncodes={0, 3},
    )
    raw_path = raw_dir / "vulture.txt"
    raw_path.write_text(completed.stdout, encoding="utf-8")
    return parse_vulture_candidates(
        raw_text=completed.stdout,
        lookup=lookup,
        config=config,
    )
