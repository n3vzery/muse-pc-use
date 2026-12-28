# Changelog

## v0.18.0

Freefall ideas ported as a clean reimplementation, no own LLM
or voice loop; see docs/FREEFALL-PORT.md for ported vs rejected.

### Added
- `dry_run: true` on every tool except health: central gate
  returns the planned action and executes nothing, in every
  mode; log and timeline marked. Dashboard Guide mode toggle
  forces dry run for mutating calls, with a banner.
- `readiness.json` in the config dir, refreshed on start and
  health: `problems[]` with plain fixes, never secrets.
  `--doctor` prints problems with fixes, `--doctor --json`
  emits JSON. Health carries `paused`, `guide_mode` and a
  `readiness` summary.
- `--demo` fake desktop CLI (simulated screen and windows,
  no capture, network or key; `--json` variant) and `--help`.
- Dashboard double-Esc kill switch to Observe; Pause/Resume
  GUI: GUI input and batch refuse with code `paused` while
  paused, kill switch clears pause.
- docs/COMMAND-GRAMMAR.md (planner grammar, safety gate
  patterns), docs/BENCHMARKS.md (latency method, no invented
  numbers), docs/FREEFALL-PORT.md (MIT attribution).
- SPDX 2.3 JSON SBOM in release assets, generated from
  Cargo.lock by scripts/make-sbom.py, in SHA256SUMS.txt and
  build provenance attestation.

### Changed
- Screenshot `if_hash` change gate documented as a planner
  pattern; unchanged screen returns `unchanged: true`, no
  image bytes, encoding skipped (already shipped, now tested
  and documented end to end).

### Breaking
- None in API v1. New optional parameter, health fields and
  error code `paused` are additive.

### Deprecated
- Nothing new. `baseline_hash` deprecation from v0.17 stands.

## v0.17.0

### Added
- Stable API v1 contract in docs/API.md, health api_version and latency budget.
- Sandbox level3 fail-closed spike gate and proof checklist.
- Owner approval PIN local-only, WebAuthn design-only.
- Multi-monitor scaling geometry tests and manual harness.
- SignPath packet refresh.

### Fixed
- wait_for_visual_change accepts documented if_hash, baseline_hash kept as alias.
- screenshot monitor wrong type is bad_request instead of silent full screen.

### Breaking
- None in API v1.

### Deprecated
- baseline_hash for wait_for_visual_change, use if_hash.
