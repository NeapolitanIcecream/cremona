from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cremona.core.models import (
    AuditConfig,
    HotspotSignal,
    RefactorAuditRunRequest,
    ToolAvailability,
)
from cremona.languages.base import LanguageScope, LanguageToolResult, ToolTracker
from cremona.languages.common import collect_files_by_extensions
from cremona.python_tools.engine import run_command

from .parsers import parse_js_ts_lizard_findings
from .scope import JsTsScopeLookup

JS_TS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
JS_TS_EXCLUDE_PATTERNS = (
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "coverage",
)


@dataclass(frozen=True)
class JsTsAuditAdapter:
    language: str = "js-ts"
    default_extensions: tuple[str, ...] = JS_TS_EXTENSIONS

    def collect_files(
        self,
        *,
        repo_root: Path,
        targets: list[str],
        exclude_patterns: tuple[str, ...],
    ) -> list[Path]:
        return collect_files_by_extensions(
            repo_root=repo_root,
            targets=targets,
            exclude_patterns=exclude_patterns,
            extensions=self.default_extensions,
            extra_exclude_patterns=JS_TS_EXCLUDE_PATTERNS,
        )

    def build_lookup(self, *, repo_root: Path, files: list[Path]) -> JsTsScopeLookup:
        return JsTsScopeLookup.from_files(repo_root=repo_root, files=files)

    def run_tools(
        self,
        *,
        scope: LanguageScope,
        request: RefactorAuditRunRequest,
        track_tool: ToolTracker | None = None,
    ) -> LanguageToolResult:
        tracker = track_tool or (lambda _name: nullcontext())
        raw_dir = request.out_dir / "raw"
        lookup = _require_js_ts_lookup(scope.lookup)
        with tracker("js-ts/lizard"):
            lizard_signals = _run_lizard_audit(
                file_args=[str(path) for path in scope.files],
                raw_dir=raw_dir,
                lookup=lookup,
                config=request.config,
            )
        return LanguageToolResult(
            language=self.language,
            hotspot_signals=lizard_signals,
            availability=(
                ToolAvailability(
                    tool="lizard",
                    language=self.language,
                    status="available",
                    reason=f"scanned {len(scope.files)} files",
                ),
            ),
        )


def _require_js_ts_lookup(lookup: Any) -> JsTsScopeLookup:
    if not isinstance(lookup, JsTsScopeLookup):
        raise TypeError("JS/TS audit adapter requires a JsTsScopeLookup.")
    return lookup


def _run_lizard_audit(
    *,
    file_args: list[str],
    raw_dir: Path,
    lookup: JsTsScopeLookup,
    config: AuditConfig,
) -> list[HotspotSignal]:
    completed = run_command(
        [
            "lizard",
            *file_args,
            "-l",
            "javascript",
            "-l",
            "typescript",
            "-l",
            "tsx",
            "--csv",
        ],
        cwd=config.repo_root,
        allowed_returncodes={0, 1},
    )
    raw_path = raw_dir / "lizard-js-ts.csv"
    raw_path.write_text(completed.stdout, encoding="utf-8")
    return parse_js_ts_lizard_findings(
        raw_text=completed.stdout,
        lookup=lookup,
        config=config,
    )
