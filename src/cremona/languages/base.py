from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from cremona.core.models import HotspotSignal, RefactorAuditRunRequest

ToolTracker = Callable[[str], AbstractContextManager[None]]


@dataclass(frozen=True)
class LanguageScope:
    language: str
    files: list[Path]
    current_scope_files: list[str]
    default_scope_files: tuple[str, ...]
    is_partial_scope: bool
    lookup: Any


@dataclass(frozen=True)
class ToolAvailability:
    tool: str
    language: str
    status: str
    reason: str = ""


@dataclass(frozen=True)
class LanguageToolResult:
    language: str
    hotspot_signals: list[HotspotSignal] = field(default_factory=list)
    dead_code_candidates: list[dict[str, Any]] = field(default_factory=list)
    availability: tuple[ToolAvailability, ...] = ()


class LanguageAuditAdapter(Protocol):
    @property
    def language(self) -> str: ...

    @property
    def default_extensions(self) -> tuple[str, ...]: ...

    def collect_files(
        self,
        *,
        repo_root: Path,
        targets: list[str],
        exclude_patterns: tuple[str, ...],
    ) -> list[Path]: ...

    def build_lookup(self, *, repo_root: Path, files: list[Path]) -> Any: ...

    def run_tools(
        self,
        *,
        scope: LanguageScope,
        request: RefactorAuditRunRequest,
        track_tool: ToolTracker | None = None,
    ) -> LanguageToolResult: ...
