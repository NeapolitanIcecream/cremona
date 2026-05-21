from __future__ import annotations

import csv
from typing import Literal, cast

from cremona.core.models import AuditConfig, HotspotSignal, SEVERITY_RANK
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
