from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import shutil
import sys

import cremona.scan as audit
from cremona.languages.js_ts import JsTsAuditAdapter
from cremona.languages.js_ts.parsers import (
    parse_eslint_complexity_findings,
    parse_js_ts_lizard_findings,
    parse_knip_dead_code_candidates,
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


def test_parse_knip_dead_code_candidates_maps_supported_issue_types() -> None:
    fixture_path = Path(__file__).parent / "fixtures" / "knip_report.json"
    lookup = JsTsScopeLookup(
        repo_root=fixture_path.parent,
        allowed_rel_paths=frozenset({"src/complex.ts", "src/unused.ts"}),
        rel_paths_by_basename={
            "complex.ts": ("src/complex.ts",),
            "unused.ts": ("src/unused.ts",),
        },
    )

    candidates = parse_knip_dead_code_candidates(
        raw_text=fixture_path.read_text(encoding="utf-8"),
        lookup=lookup,
        config=CONFIG,
    )

    candidate_ids = {str(candidate["id"]) for candidate in candidates}
    assert "src/unused.ts::unused_file::src/unused.ts" in candidate_ids
    assert "src/complex.ts::unused_export::unusedExport" in candidate_ids
    assert "src/complex.ts::unused_type_export::UnusedType" in candidate_ids
    assert "src/complex.ts::unused_enum_member::Stale" in candidate_ids
    assert "src/complex.ts::duplicate_export::Registration" in candidate_ids
    assert "src/complex.ts::duplicate_export::default" in candidate_ids
    assert all(candidate["language"] == "js-ts" for candidate in candidates)
    assert all(candidate["tool"] == "knip" for candidate in candidates)
    assert all(candidate["classification"] == "review_candidate" for candidate in candidates)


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
    assert report["tool_summaries"]["js-ts/knip"]["status"] == "disabled"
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


def test_configured_eslint_command_missing_executable_is_reported_without_failing_scan(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    (source_dir / "complex.ts").write_text(
        "export function complex() { return 1; }\n",
        encoding="utf-8",
    )
    config = audit.load_audit_config(repo_root=tmp_path)
    config = replace(
        config,
        js_ts=replace(
            config.js_ts,
            eslint_command="definitely-not-a-real-eslint",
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
    assert "definitely-not-a-real-eslint" in eslint_summary["reason"]
    assert "not found" in eslint_summary["reason"]


def test_js_ts_scan_reports_knip_unavailable_when_package_has_no_command(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    (source_dir / "complex.ts").write_text(
        "export function complex() { return 1; }\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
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

    assert report["tool_summaries"]["js-ts/knip"]["status"] == "unavailable"
    assert "node_modules/.bin/knip" in report["tool_summaries"]["js-ts/knip"]["reason"]


def test_configured_knip_command_contributes_review_candidates(tmp_path: Path) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    (source_dir / "complex.ts").write_text(
        "export function complex() { return 1; }\n",
        encoding="utf-8",
    )
    (source_dir / "unused.ts").write_text("export const unused = 1;\n", encoding="utf-8")
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
    fake_knip = tmp_path / "fake-knip.py"
    fixture_path = Path(__file__).parent / "fixtures" / "knip_report.json"
    fake_knip.write_text(
        f"""
from __future__ import annotations

from pathlib import Path

print(Path({str(fixture_path)!r}).read_text(encoding="utf-8"))
""".strip()
        + "\n",
        encoding="utf-8",
    )
    config = audit.load_audit_config(repo_root=tmp_path)
    config = replace(
        config,
        js_ts=replace(
            config.js_ts,
            knip_command=f"{sys.executable} {fake_knip}",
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

    assert report["tool_summaries"]["js-ts/knip"]["status"] == "available"
    assert any(
        candidate["tool"] == "knip" and candidate["kind"] == "unused_file"
        for candidate in report["dead_code_candidates"]
    )


def test_configured_knip_command_missing_executable_is_reported_without_failing_scan(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    (source_dir / "complex.ts").write_text(
        "export function complex() { return 1; }\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
    config = audit.load_audit_config(repo_root=tmp_path)
    config = replace(
        config,
        js_ts=replace(
            config.js_ts,
            knip_command="definitely-not-a-real-knip",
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

    knip_summary = report["tool_summaries"]["js-ts/knip"]
    assert knip_summary["status"] == "error"
    assert "definitely-not-a-real-knip" in knip_summary["reason"]
    assert "not found" in knip_summary["reason"]


def test_js_ts_fixture_project_end_to_end_scan(tmp_path: Path) -> None:
    fixture_project = Path(__file__).parent / "fixtures" / "js_ts_project"
    project_root = tmp_path / "js_ts_project"
    shutil.copytree(fixture_project, project_root)
    config = audit.load_audit_config(repo_root=project_root)
    config = replace(
        config,
        js_ts=replace(
            config.js_ts,
            eslint_command=f"{sys.executable} {project_root / 'tools' / 'fake-eslint.py'}",
            knip_command=f"{sys.executable} {project_root / 'tools' / 'fake-knip.py'}",
            lcov_path=project_root / "coverage" / "lcov.info",
        ),
    )

    report = audit.run_scan(
        audit.ScanRequest(
            scope_targets=["."],
            out_dir=tmp_path / "audit-out",
            baseline_path=tmp_path / "baseline.json",
            config=config,
            profile="generic-python",
            languages=("js-ts",),
        )
    )

    assert set(report["scope"]["files"]) >= {
        "src/complex.ts",
        "src/component.tsx",
    }
    assert any("js-ts/lizard" in hotspot["tools"] for hotspot in report["hotspots"])
    assert any("js-ts/eslint" in hotspot["tools"] for hotspot in report["hotspots"])
    assert any(
        candidate["tool"] == "knip" for candidate in report["dead_code_candidates"]
    )
    coverage_by_file = {
        item["file"]: item["coverage"] for item in report["agent_routing_queue"]
    }
    assert coverage_by_file["src/complex.ts"]["mode"] == "line"
    assert report["tool_summaries"]["js-ts/lizard"]["status"] == "available"
    assert report["tool_summaries"]["js-ts/eslint"]["status"] == "available"
    assert report["tool_summaries"]["js-ts/knip"]["status"] == "available"
    report_md = (tmp_path / "audit-out" / "report.md").read_text(encoding="utf-8")
    assert "src/complex.ts" in report_md
