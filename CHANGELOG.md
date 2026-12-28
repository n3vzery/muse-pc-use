# Changelog

## v0.19.0

Dashboard redesign, no API or tool changes.

### Changed
- Dashboard rebuilt on SL UI Matte, adapted from the catalog
  components matte-views-navigation (segmented mode track),
  matte-glide-toggle (switches), matte-status-display (dark
  cards and status badges) and matte-copy (soft press, copied
  confirmation). Embedded vanilla CSS and JS only: no external
  assets, no web font, no CDN, Lucide inline SVG icons. Every
  dashboard function, form, polling fragment and keyboard
  shortcut is kept; mode buttons carry Lucide icons and the
  copy confirmation no longer drops the icon.
- Fresh dashboard screenshot replaces the v0.8.0 shot in
  README.md and on the landing site.

### Security
- Dashboard HTML responses carry a strict Content-Security-Policy
  (default-src 'none', inline style and script only, form-action
  and connect-src same-origin, frame-ancestors 'none') plus
  X-Content-Type-Options nosniff, Referrer-Policy no-referrer,
  X-Frame-Options DENY and Cache-Control no-store. The page was
  already fully embedded, so nothing external can load now even
  if markup injection ever slipped through escaping.
- Regression test pins the Matte tokens, the absence of external
  assets and the full set of dashboard form actions.

### Breaking
- None in API v1.

## v0.18.1

Verifier P2 fixes on the v0.18.0 safety gates. No new tools.

### Fixed
- Guide mode is in the pre-run recheck: turning guide mode or
  Pause on while an approval card waits stops the approved
  call (guide returns the dry-run plan, Pause refuses GUI
  input) and PreToolUse hooks do not run. Guide-on also bumps
  the batch epoch, so a running batch stops between actions,
  same as Pause-on and the kill switch.
- `readiness.json` is refreshed on dashboard mode changes, the
  kill switch (dashboard, double-Esc and tray), and the
  persistent-Turbo toggle, not only on start and health.
- Pause and guide mode persist in config.json and are restored
  on restart and self-update; the kill switch clears the
  persisted pause. Doctor reads both from config.
- Doctor docs corrected: `--doctor` output is wider than
  readiness.json (local paths, boot id, watchdog pid, on
  Windows the autostart command with the username), so it is
  not paste-safe for a public issue without redacting those
  fields, and checking the stop flag clears a stale one and
  logs the cleanup, so doctor is not strictly read-only.
  Still no key material in either output.
- SBOM generation: unique SPDXID per package occurrence in
  the lock file (same
  name and version from different sources no longer collide),
  `downloadLocation` comes from the Cargo.lock source (git
  sources keep their repository URL, unknown sources are
  NOASSERTION instead of a guessed crates.io URL), and
  `--version` must match the root package version in the lock
  file or generation fails. Tests in scripts/test_make_sbom.py,
  run in the Build workflow.

### Changed
- `dry_run: null` is now `bad_request` instead of silently
  false, and a non-boolean or null `dry_run` inside a batch
  action is `bad_request` even in a dry batch. Fail closed:
  a planner typo cannot turn a plan into an execution.
  Omit `dry_run` or send a boolean.

### Breaking
- Only the `dry_run: null` tightening above, inside API v1.
  Clients sending a boolean or omitting the field are
  unaffected.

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
