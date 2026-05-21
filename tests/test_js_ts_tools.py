from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys

import cremona.scan as audit
from cremona.languages.js_ts import JsTsAuditAdapter
from cremona.languages.js_ts.parsers import (
    parse_eslint_complexity_findings,
    parse_js_ts_lizard_findings,
)
from cremona.languages.js_ts.scope import JsTsScopeLookup

CONFIG = audit.load_audit_config(repo_root=Path(__file__).resolve().parents[1])
audit._set_active_profile(audit.get_profile("generic-python"))


def test_js_ts_adapter_collects_configured_extensions_and_skips_generated_dirs(
    tmp_path: Path,
) -> None:
    for relative_path in (
        "src/app.ts",
        "src/component.tsx",
        "src/plain.js",
        "src/view.jsx",
        "node_modules/pkg/index.ts",
        "dist/generated.js",
        "build/generated.ts",
        ".next/server/app.js",
        "coverage/lcov-helper.ts",
    ):
        path = tmp_path / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("export const value = 1;\n", encoding="utf-8")

    files = JsTsAuditAdapter().collect_files(
        repo_root=tmp_path,
        targets=["."],
        exclude_patterns=(),
    )

    assert [audit.relative_path(path, tmp_path) for path in files] == [
        "src/app.ts",
        "src/component.tsx",
        "src/plain.js",
        "src/view.jsx",
    ]


def test_parse_js_ts_lizard_findings_maps_csv_to_hotspot_signal() -> None:
    fixture_path = Path(__file__).parent / "fixtures" / "js_ts_lizard.csv"
    lookup = JsTsScopeLookup(
        repo_root=fixture_path.parent,
        allowed_rel_paths=frozenset({"src/complex.ts"}),
        rel_paths_by_basename={"complex.ts": ("src/complex.ts",)},
    )

    findings = parse_js_ts_lizard_findings(
        raw_text=fixture_path.read_text(encoding="utf-8"),
        lookup=lookup,
        config=CONFIG,
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.language == "js-ts"
    assert finding.tool == "lizard"
    assert finding.file == "src/complex.ts"
    assert finding.symbol == "complex"
    assert finding.severity == "critical"
    assert finding.metrics["cyclomatic_complexity"] == 31
    assert finding.metrics["nloc"] == 120


def test_parse_eslint_complexity_findings_maps_json_to_hotspot_signal() -> None:
    fixture_path = Path(__file__).parent / "fixtures" / "eslint_complexity.json"
    lookup = JsTsScopeLookup(
        repo_root=fixture_path.parent,
        allowed_rel_paths=frozenset({"src/complex.ts"}),
        rel_paths_by_basename={"complex.ts": ("src/complex.ts",)},
    )

    findings = parse_eslint_complexity_findings(
        raw_text=fixture_path.read_text(encoding="utf-8"),
        lookup=lookup,
        config=CONFIG,
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.language == "js-ts"
    assert finding.tool == "eslint"
    assert finding.file == "src/complex.ts"
    assert finding.symbol == "complex"
    assert finding.severity == "high"
    assert finding.metrics["cyclomatic_complexity"] == 16


def test_run_scan_with_js_ts_language_scans_typescript_scope(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    branches = "\n".join(
        f"  if (x > {index}) return {index};" for index in range(20)
    )
    (source_dir / "complex.ts").write_text(
        "export function complex(x: number): number {\n"
        f"{branches}\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    config = audit.load_audit_config(repo_root=tmp_path)

    report = audit.run_scan(
        audit.ScanRequest(
            scope_targets=["src"],
            out_dir=tmp_path / "audit-out",
            baseline_path=tmp_path / "baseline.json",
            config=config,
            profile="generic-python",
            languages=("js-ts",),
        )
    )

    assert report["scope"]["files"] == ["src/complex.ts"]
    assert (tmp_path / "audit-out" / "raw" / "lizard-js-ts.csv").exists()
    assert report["tool_summaries"]["js-ts/lizard"]["status"] == "available"
    assert report["tool_summaries"]["js-ts/eslint"]["status"] == "unavailable"
    assert "node_modules/.bin/eslint" in report["tool_summaries"]["js-ts/eslint"]["reason"]
    assert any(
        hotspot["language"] == "js-ts" and "js-ts/lizard" in hotspot["tools"]
        for hotspot in report["hotspots"]
    )


def test_configured_eslint_command_returning_one_contributes_complexity_hotspots(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    source_path = source_dir / "complex.ts"
    source_path.write_text("export function complex() { return 1; }\n", encoding="utf-8")
    fake_eslint = tmp_path / "fake-eslint.py"
    fake_eslint.write_text(
        """
from __future__ import annotations

import json
import sys

print(json.dumps([
    {
        "filePath": sys.argv[1],
        "messages": [
            {
                "ruleId": "complexity",
                "message": "Function 'complex' has a complexity of 16. Maximum allowed is 10.",
                "line": 1,
                "column": 1,
            }
        ],
    }
]))
raise SystemExit(1)
""".strip()
        + "\n",
        encoding="utf-8",
    )
    config = audit.load_audit_config(repo_root=tmp_path)
    config = replace(
        config,
        js_ts=replace(
            config.js_ts,
            eslint_command=f"{sys.executable} {fake_eslint}",
        ),
    )

    report = audit.run_scan(
        audit.ScanRequest(
            scope_targets=["src"],
            out_dir=tmp_path / "audit-out",
            baseline_path=tmp_path / "baseline.json",
            config=config,
            profile="generic-python",
            languages=("js-ts",),
        )
    )

    assert (tmp_path / "audit-out" / "raw" / "eslint-js-ts.json").exists()
    assert report["tool_summaries"]["js-ts/eslint"]["status"] == "available"
    assert any(
        "js-ts/eslint" in hotspot["tools"] for hotspot in report["hotspots"]
    )


def test_configured_eslint_command_error_is_reported_without_failing_scan(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    (source_dir / "complex.ts").write_text(
        "export function complex() { return 1; }\n",
        encoding="utf-8",
    )
    fake_eslint = tmp_path / "fake-eslint-error.py"
    fake_eslint.write_text(
        """
from __future__ import annotations

import sys

sys.stderr.write("eslint config error")
raise SystemExit(2)
""".strip()
        + "\n",
        encoding="utf-8",
    )
    config = audit.load_audit_config(repo_root=tmp_path)
    config = replace(
        config,
        js_ts=replace(
            config.js_ts,
            eslint_command=f"{sys.executable} {fake_eslint}",
        ),
    )

    report = audit.run_scan(
        audit.ScanRequest(
            scope_targets=["src"],
            out_dir=tmp_path / "audit-out",
            baseline_path=tmp_path / "baseline.json",
            config=config,
            profile="generic-python",
            languages=("js-ts",),
        )
    )

    eslint_summary = report["tool_summaries"]["js-ts/eslint"]
    assert eslint_summary["status"] == "error"
    assert "eslint config error" in eslint_summary["reason"]
