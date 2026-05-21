from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from cremona.languages import (
    LanguageScope,
    LanguageToolResult,
    ToolTracker,
    build_language_registry,
)
from cremona.core.models import RefactorAuditRunRequest


class _FakeAdapter:
    def __init__(self, language: str) -> None:
        self.language = language
        self.default_extensions = (f".{language}",)

    def collect_files(
        self,
        *,
        repo_root: Path,
        targets: list[str],
        exclude_patterns: tuple[str, ...],
    ) -> list[Path]:
        return []

    def build_lookup(self, *, repo_root: Path, files: list[Path]) -> Any:
        return None

    def run_tools(
        self,
        *,
        scope: LanguageScope,
        request: RefactorAuditRunRequest,
        track_tool: ToolTracker | None = None,
    ) -> LanguageToolResult:
        return LanguageToolResult(language=self.language)


def test_language_registry_resolves_enabled_languages_in_order() -> None:
    python = _FakeAdapter("python")
    js_ts = _FakeAdapter("js-ts")
    registry = build_language_registry([python, js_ts])

    assert registry.resolve(["js-ts", "python"]) == (js_ts, python)
    assert registry.languages() == ("js-ts", "python")


def test_language_registry_rejects_duplicate_adapters() -> None:
    with pytest.raises(ValueError, match="Duplicate audit language adapter: python"):
        build_language_registry([_FakeAdapter("python"), _FakeAdapter("python")])


def test_language_registry_rejects_unknown_languages() -> None:
    registry = build_language_registry([_FakeAdapter("python")])

    with pytest.raises(ValueError, match="Unknown audit language: js-ts"):
        registry.resolve(["python", "js-ts"])
