# Changelog

All notable changes to Cremona are documented here.

## [Unreleased]

### Added

- Added schema 4 report output with language-aware hotspot signals and `language/tool` tool summaries.
- Added configurable JavaScript and TypeScript audits with `--language js-ts` and `[tool.cremona.languages]`.
- Added JS/TS `lizard` hotspots, optional ESLint complexity signals, optional Knip review candidates, and LCOV coverage summaries.

### Changed

- Baselines now use schema 4. Regenerate schema 3 baselines with `cremona scan --update-baseline` after reviewing the new report shape.

## [0.1.2] - 2026-04-23

### Added

- Added optional sticky PR comments to the reusable GitHub workflow, including same-repository PR gating, fallback behavior when `report.json` is missing, and configurable routing and hotspot limits.

## [0.1.1] - 2026-04-22

### Added

- Added PR-friendly Cremona CI output through a workflow summary and uploaded report artifact.
- Added a reusable GitHub workflow so external repositories can call Cremona without copying the full CI job.
- Added comparison, FAQ, case study, and reusable-workflow docs to support evaluation and rollout in external repositories.

## [0.1.0] - 2026-04-22

### Highlights

- Published the first public release shape for `uvx cremona scan /path/to/repo`, `pipx install cremona`, and wheel-based installs.
- Reworked the public README around quickstart, example output, Codex workflow, and CI adoption.
- Added task-focused docs for quickstart, CI gating, report interpretation, Codex usage, troubleshooting, and release operations.
- Added contributor and trust files, issue and PR templates, Dependabot, and an OpenSSF Scorecard workflow.

### Breaking changes

- Baselines use `schema_version = 3`. Regenerate older baselines with `cremona scan --update-baseline`.
