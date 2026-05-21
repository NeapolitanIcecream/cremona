from __future__ import annotations

import csv
import json
import re
from typing import Literal, cast

from cremona.core.models import AuditConfig, HotspotSignal, SEVERITY_RANK
from cremona.core.routing import infer_subsystem
from cremona.python_tools.engine import optional_int

from .scope import JsTsScopeLookup, resolve_reported_path


def parse_js_ts_lizard_findings(
    *,
    raw_text: str,
    lookup: JsTsScopeLookup,
    config: AuditConfig,
) -> list[HotspotSignal]:
    findings: list[HotspotSignal] = []
    rows = csv.reader(raw_text.splitlines())
    for row in rows:
        if len(row) != 11:
            continue
        nloc = optional_int(row[0])
        ccn = optional_int(row[1])
        token_count = optional_int(row[2])
        parameter_count = optional_int(row[3])
        length = optional_int(row[4])
        start_line = optional_int(row[9])
        if any(
            value is None
            for value in (nloc, ccn, token_count, parameter_count, length, start_line)
        ):
            continue
        assert nloc is not None
        assert ccn is not None
        assert token_count is not None
        assert parameter_count is not None
        assert length is not None
        assert start_line is not None
        rel_path = resolve_reported_path(row[6], lookup)
        if rel_path is None:
            continue
        severities = {
            "ccn": config.lizard.ccn.classify(ccn),
            "nloc": config.lizard.nloc.classify(nloc),
            "parameter_count": config.lizard.parameter_count.classify(parameter_count),
        }
        ranked = [value for value in severities.values() if value is not None]
        if not ranked:
            continue
        severity = cast(
            Literal["warning", "high", "critical"],
            max(ranked, key=lambda value: SEVERITY_RANK[value]),
        )
        symbol = str(row[7]).strip() or (
            f"line:{start_line}" if start_line is not None else "<unknown>"
        )
        findings.append(
            HotspotSignal(
                language="js-ts",
                tool="lizard",
                file=rel_path,
                symbol=symbol,
                line=start_line,
                severity=severity,
                metrics={
                    "ccn": ccn,
                    "cyclomatic_complexity": ccn,
                    "nloc": nloc,
                    "parameter_count": parameter_count,
                    "length": length,
                    "token_count": token_count,
                },
                message=(
                    f"CCN={ccn}, NLOC={nloc}, parameter_count={parameter_count}, "
                    f"length={length}"
                ),
            )
        )
    return findings


def parse_eslint_complexity_findings(
    *,
    raw_text: str,
    lookup: JsTsScopeLookup,
    config: AuditConfig,
) -> list[HotspotSignal]:
    findings: list[HotspotSignal] = []
    payload = json.loads(raw_text or "[]")
    if not isinstance(payload, list):
        return findings
    for file_item in payload:
        if not isinstance(file_item, dict):
            continue
        rel_path = resolve_reported_path(str(file_item.get("filePath", "")), lookup)
        if rel_path is None:
            continue
        messages = file_item.get("messages", [])
        if not isinstance(messages, list):
            continue
        for message_item in messages:
            if not isinstance(message_item, dict):
                continue
            if message_item.get("ruleId") != "complexity":
                continue
            message = str(message_item.get("message") or "")
            complexity = _parse_eslint_complexity(message)
            if complexity is None:
                continue
            severity = config.ruff.classify(complexity)
            if severity is None:
                continue
            line = optional_int(message_item.get("line"))
            findings.append(
                HotspotSignal(
                    language="js-ts",
                    tool="eslint",
                    file=rel_path,
                    symbol=_parse_eslint_symbol(message, line=line),
                    line=line,
                    severity=severity,
                    metrics={
                        "complexity": complexity,
                        "cyclomatic_complexity": complexity,
                    },
                    message=message,
                )
            )
    return findings


def _parse_eslint_complexity(message: str) -> int | None:
    for pattern in (
        r"complexity\s+of\s+(?P<value>\d+)",
        r"complexity[^0-9]+(?P<value>\d+)",
    ):
        match = re.search(pattern, message, flags=re.IGNORECASE)
        if match is not None:
            return int(match.group("value"))
    return None


def _parse_eslint_symbol(message: str, *, line: int | None) -> str:
    match = re.search(r"['\"`]([^'\"`]+)['\"`]", message)
    if match is not None:
        return match.group(1)
    if line is not None:
        return f"line:{line}"
    return "<unknown>"


_KNIP_ISSUE_KINDS = {
    "exports": "unused_export",
    "types": "unused_type_export",
    "nsExports": "unused_namespace_export",
    "nsTypes": "unused_namespace_type_export",
    "enumMembers": "unused_enum_member",
    "namespaceMembers": "unused_namespace_member",
    "duplicates": "duplicate_export",
}


def parse_knip_dead_code_candidates(
    *,
    raw_text: str,
    lookup: JsTsScopeLookup,
    config: AuditConfig,
) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    payload = json.loads(raw_text or "{}")
    if not isinstance(payload, dict):
        return candidates
    files = payload.get("files", [])
    if isinstance(files, list):
        for item in files:
            rel_path = resolve_reported_path(str(item), lookup)
            if rel_path is None:
                continue
            candidates.append(
                _knip_candidate(
                    rel_path=rel_path,
                    kind="unused_file",
                    symbol=rel_path,
                    line=None,
                    config=config,
                )
            )
    issues = payload.get("issues", [])
    if not isinstance(issues, list):
        return sorted(candidates, key=_knip_candidate_sort_key)
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        rel_path = resolve_reported_path(str(issue.get("file", "")), lookup)
        if rel_path is None:
            continue
        for issue_key, kind in _KNIP_ISSUE_KINDS.items():
            raw_items = issue.get(issue_key, [])
            if not isinstance(raw_items, list):
                continue
            for raw_item in raw_items:
                parsed = _parse_knip_issue_item(raw_item)
                if parsed is None:
                    continue
                symbol, line = parsed
                candidates.append(
                    _knip_candidate(
                        rel_path=rel_path,
                        kind=kind,
                        symbol=symbol,
                        line=line,
                        config=config,
                    )
                )
    return sorted(candidates, key=_knip_candidate_sort_key)


def _parse_knip_issue_item(raw_item: object) -> tuple[str, int | None] | None:
    if isinstance(raw_item, str):
        return (raw_item, None)
    if not isinstance(raw_item, dict):
        return None
    symbol = str(raw_item.get("name") or raw_item.get("namespace") or "").strip()
    if not symbol:
        return None
    return (symbol, optional_int(raw_item.get("line")))


def _knip_candidate(
    *,
    rel_path: str,
    kind: str,
    symbol: str,
    line: int | None,
    config: AuditConfig,
) -> dict[str, object]:
    return {
        "id": f"{rel_path}::{kind}::{symbol}",
        "language": "js-ts",
        "tool": "knip",
        "file": rel_path,
        "line": line,
        "symbol": symbol,
        "kind": kind,
        "confidence": config.vulture.review_candidate_min,
        "classification": "review_candidate",
        "subsystem": infer_subsystem(rel_path),
        "size": None,
    }


def _knip_candidate_sort_key(item: dict[str, object]) -> tuple[object, ...]:
    return (str(item["file"]), str(item["kind"]), str(item["symbol"]))
