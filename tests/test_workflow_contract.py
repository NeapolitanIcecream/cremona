from __future__ import annotations

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


def test_reusable_gate_exposes_configurable_scan_command() -> None:
    workflow_text = (
        REPO_ROOT / ".github" / "workflows" / "reusable-gate.yml"
    ).read_text(encoding="utf-8")

    assert "scan-command:" in workflow_text
    assert "default: \"uvx cremona scan\"" in workflow_text
    assert "CREMONA_SCAN_COMMAND: ${{ inputs.scan-command }}" in workflow_text
    assert '*shlex.split(os.environ["CREMONA_SCAN_COMMAND"])' in workflow_text


def test_reusable_gate_selftest_runs_checked_out_source() -> None:
    workflow_text = (
        REPO_ROOT / ".github" / "workflows" / "reusable-gate-selftest.yml"
    ).read_text(encoding="utf-8")

    assert "scan-command: uv run cremona scan" in workflow_text
