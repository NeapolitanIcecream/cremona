from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from .base import LanguageAuditAdapter


@dataclass(frozen=True)
class LanguageRegistry:
    adapters: Mapping[str, LanguageAuditAdapter]

    def get(self, language: str) -> LanguageAuditAdapter:
        try:
            return self.adapters[language]
        except KeyError as exc:
            raise ValueError(f"Unknown audit language: {language}") from exc

    def resolve(self, enabled: Iterable[str]) -> tuple[LanguageAuditAdapter, ...]:
        return tuple(self.get(language) for language in enabled)

    def languages(self) -> tuple[str, ...]:
        return tuple(sorted(self.adapters))


def build_language_registry(
    adapters: Iterable[LanguageAuditAdapter],
) -> LanguageRegistry:
    by_language: dict[str, LanguageAuditAdapter] = {}
    for adapter in adapters:
        language = adapter.language
        if language in by_language:
            raise ValueError(f"Duplicate audit language adapter: {language}")
        by_language[language] = adapter
    return LanguageRegistry(adapters=by_language)
