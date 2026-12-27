# Changelog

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
