from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import cremona.scan as audit


def test_load_coverage_summary_reads_lcov_relative_paths(tmp_path: Path) -> None:
    lcov_path = Path(__file__).parent / "fixtures" / "js_ts_lcov.info"

    coverage = audit.load_coverage_summary(
        coverage_json=None,
        repo_root=tmp_path,
        tracked_files={"src/complex.ts", "src/line-only.ts", "src/missing.ts"},
        sources=(audit.CoverageSource(kind="lcov", path=lcov_path, language="js-ts"),),
    )

    assert coverage["status"] == "available"
    assert coverage["files"]["src/complex.ts"] == {
        "mode": "branch",
        "fraction": 0.5,
    }
    assert coverage["files"]["src/line-only.ts"] == {
        "mode": "line",
        "fraction": 0.5,
    }
    assert coverage["files"]["src/missing.ts"] == {
        "mode": "unknown",
        "fraction": None,
    }
    assert coverage["sources"][0]["matched_file_count"] == 2


def test_load_coverage_summary_reads_lcov_absolute_paths(tmp_path: Path) -> None:
    source_path = tmp_path / "src" / "absolute.ts"
    source_path.parent.mkdir(parents=True, exist_ok=True)
    source_path.write_text("export const value = 1;\n", encoding="utf-8")
    lcov_path = tmp_path / "lcov.info"
    lcov_path.write_text(
        f"SF:{source_path}\nDA:1,1\nLF:1\nLH:1\nend_of_record\n",
        encoding="utf-8",
    )

    coverage = audit.load_coverage_summary(
        coverage_json=None,
        repo_root=tmp_path,
        tracked_files={"src/absolute.ts"},
        sources=(audit.CoverageSource(kind="lcov", path=lcov_path, language="js-ts"),),
    )

    assert coverage["files"]["src/absolute.ts"] == {
        "mode": "line",
        "fraction": 1.0,
    }


def test_load_coverage_summary_keeps_branch_coverage_over_line_duplicate(
    tmp_path: Path,
) -> None:
    coverage_json = tmp_path / "coverage.json"
    coverage_json.write_text(
        json.dumps(
            {
                "files": {
                    "src/shared.ts": {
                        "summary": {"covered_lines": 1, "num_statements": 2}
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    lcov_path = tmp_path / "lcov.info"
    lcov_path.write_text(
        "SF:src/shared.ts\nLF:2\nLH:2\nBRF:4\nBRH:3\nend_of_record\n",
        encoding="utf-8",
    )

    coverage = audit.load_coverage_summary(
        coverage_json=coverage_json,
        repo_root=tmp_path,
        tracked_files={"src/shared.ts"},
        sources=(audit.CoverageSource(kind="lcov", path=lcov_path, language="js-ts"),),
    )

    assert coverage["files"]["src/shared.ts"] == {
        "mode": "branch",
        "fraction": 0.75,
    }


def test_run_scan_merges_python_coverage_json_and_js_ts_lcov(
    tmp_path: Path,
) -> None:
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    (source_dir / "covered.py").write_text("def covered() -> int:\n    return 1\n", encoding="utf-8")
    (source_dir / "complex.ts").write_text(
        "export function complex() { return 1; }\n",
        encoding="utf-8",
    )
    coverage_json = tmp_path / "coverage.json"
    coverage_json.write_text(
        json.dumps(
            {
                "files": {
                    "src/covered.py": {
                        "summary": {"covered_lines": 3, "num_statements": 4}
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    lcov_path = tmp_path / "coverage" / "lcov.info"
    lcov_path.parent.mkdir()
    lcov_path.write_text(
        "SF:src/complex.ts\nDA:1,1\nLF:1\nLH:1\nend_of_record\n",
        encoding="utf-8",
    )
    config = audit.load_audit_config(repo_root=tmp_path)
    config = replace(
        config,
        js_ts=replace(config.js_ts, lcov_path=lcov_path),
    )

    report = audit.run_scan(
        audit.ScanRequest(
            scope_targets=["src"],
            out_dir=tmp_path / "audit-out",
            baseline_path=tmp_path / "baseline.json",
            coverage_json=coverage_json,
            config=config,
            profile="generic-python",
            languages=("python", "js-ts"),
        )
    )

    coverage_by_file = {
        item["file"]: item["coverage"] for item in report["agent_routing_queue"]
    }
    assert coverage_by_file["src/covered.py"] == {
        "mode": "line",
        "fraction": 0.75,
    }
    assert coverage_by_file["src/complex.ts"] == {
        "mode": "line",
        "fraction": 1.0,
    }
