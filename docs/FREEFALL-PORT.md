# Freefall port notes (v0.18.0, hardened v0.18.1)

Ideas ported from [walidboulanouar/freefall](https://github.com/walidboulanouar/freefall)
(MIT licensed), at the owner's request. This is a clean
reimplementation of the ideas in this codebase's own shape:
no freefall code was copied, cloned, built or run for this port.

Positioning stays as before: muse-pc-use is not another agent
app. There is no own LLM loop and no voice loop here. The
planner is the MCP client you already use (Muse, Claude Code,
Cursor); this agent is the harness with permission modes, a
hard deny for secrets, and now the safety gates below.

## Ported

- **Dry run and guide mode.** Every tool except `health`
  accepts `dry_run: true`: the central gate returns the planned
  action (redacted summary, destructive flag, whether approval
  would be needed, deny/observe/pause blocks) and executes
  nothing, in every mode. The dashboard Guide mode toggle
  forces dry run for every mutating call, with a banner in the
  Mode panel. Log and timeline mark `dry-run planned, not
  executed`. See docs/COMMAND-GRAMMAR.md.
- **Readiness report.** `readiness.json` in the config dir,
  refreshed on agent start, on every health call, and on
  mode, kill and persistent-Turbo changes (v0.18.1):
  `ready`, `mode`, `paused`, `guide_mode` and `problems[]`,
  each with a plain fix. Never secrets. `--doctor` prints
  problems with fixes too, but only the subset it can see
  without the running agent (config, dashboard, watchdog,
  stop flag, persisted Pause and guide mode): allowlist,
  Tailscale, tunnel, jobs, sandbox and update problems live
  only in readiness.json and health. Doctor output is wider
  in other fields (local paths, boot id,
  watchdog pid, Windows autostart command), so it is not
  paste-safe publicly without redaction, and checking the
  stop flag clears a stale one. Health carries the readiness
  summary under `readiness`. Pause and guide mode persist in
  config.json across restarts (v0.18.1) and are rechecked
  after the approval card wait, before hooks.
- **Fake-desktop demo.** `--demo` (and `--demo --json`) prints
  a simulated screen, monitor and window list plus an example
  dry-run plan. No capture, no network, no key, no config
  read, exits ok. For trying planner output shapes offline.
- **Double-Esc kill switch and user-input pause.** Two Escape
  presses within 800 ms in the dashboard drop to Observe, same
  as the Kill switch button (ignored while typing in a field).
  Dashboard Pause/Resume refuses GUI input and batch actions
  while the user holds the mouse and keyboard; reads, files
  and shell still run. Health reports `paused`; the kill
  switch clears pause.
- **Change-gated screenshot.** Already present before this
  port and now documented as a first-class pattern: pass
  `if_hash` from a previous screenshot, an unchanged screen
  returns `unchanged: true` with no image bytes and encoding
  is skipped. `wait_for_visual_change` takes the same
  `if_hash` baseline. See docs/COMMAND-GRAMMAR.md.
- **Command grammar for planner clients.**
  docs/COMMAND-GRAMMAR.md: tool shapes, the plan-then-run
  loop, batch rules, error codes worth branching on.
- **Benchmark method.** docs/BENCHMARKS.md: how latency is
  measured here, with no invented numbers.
- **Safety gate patterns.** Documented in
  docs/COMMAND-GRAMMAR.md and SECURITY.md: dry run before
  mutation, guide mode for first contact, pause for user
  input, double-Esc and kill switch, deny rules inside the
  plan, scope checked before planning.
- **SBOM.** Release assets include
  `muse-pc-use-<version>.spdx.json`, an SPDX 2.3 JSON SBOM
  generated from `agent/Cargo.lock` by
  `scripts/make-sbom.py` (standard library only), listed in
  SHA256SUMS.txt and covered by build provenance attestation.
  Dependency licenses are NOASSERTION because Cargo.lock does
  not carry them.

## Rejected, on purpose

- **Own LLM or voice loop.** That would make this another
  agent app competing with the client that already plans.
  Rejected by positioning, not by difficulty.
- **Anything that widens access.** No new remote surface: the
  dashboard stays local, pause/guide/kill stay dashboard-only,
  and a dry run is still scope-checked before planning, so a
  narrow client key cannot even plan outside its scope.
- **Fake benchmark numbers.** The method is documented;
  numbers come only from health `performance.observed_tool_ms`
  on a real PC or a recorded run in docs/BENCHMARKS.md.
