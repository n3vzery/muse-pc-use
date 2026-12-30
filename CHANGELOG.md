# Changelog

## v1.1.10

### Fixed
- No more cmd window flash every five minutes. The rescue
  task launch was creating a console window because the exe
  was a console-subsystem binary: Windows allocated the
  console before main ran, and the watchdog FreeConsole only
  closed it after the flash. The exe is now a Windows GUI
  subsystem binary, so agent, watchdog, autostart and rescue
  starts allocate no console at all. CLI modes (--version,
  --doctor, --demo, --help, --mcp-stdio) attach to the parent
  terminal when stdout is not already a pipe or file, and
  --console attaches or allocates as before. Tray Open
  terminal is unchanged.
- run_command and job PowerShell children no longer flash a
  window either (same report from a second PC on v1.1.7):
  -WindowStyle Hidden on every PowerShell spawn and SW_HIDE
  in the sandbox STARTUPINFO, on top of the CREATE_NO_WINDOW
  that was already there.

## v1.1.8

### Fixed
- The control pill no longer sticks on screen. Root cause:
  it showed whenever the control session was not Idle, and
  no transition ever returned Active or TakenOver to Idle,
  so "You have control [Return control]" stayed forever.
  Now the pill auto-hides 20 s after a takeover or after
  the last GUI action, and an Active session with no GUI
  action for 120 s expires back to Idle.
- The pill has an [X] that dismisses it for the current
  session state and a [Never show] that persists in config
  (control_pill_never_show, also in health) until re-enabled
  with the dashboard "Show control pill" checkbox. Allow and
  Return stay available in the dashboard and on Ctrl+Alt+M
  while the pill is hidden.

## v1.1.7

### Added
- Rescue scheduled task, the layer under the watchdog: a
  per-user Task Scheduler entry ("muse-pc-use rescue", no
  admin) starts the watchdog at logon and every 5 minutes, so
  agent and watchdog both dead revives without a reboot or a
  remote-desktop rescue. IgnoreNew, StartWhenAvailable, runs
  on battery, visible in Task Scheduler, no execution time
  limit. It is tied to autostart: on creates it, off deletes
  it, the uninstaller deletes it first, the installer disables
  it around the exe copy and re-enables it on every path, and
  the agent self-repairs it at startup when autostart is on
  and the task is missing, stale or disabled. An intentional
  stop flag makes the five-minute launch exit quietly, Exit is
  never undone. State is in health (`rescue_task`), the
  dashboard Autostart section and `--doctor`.
- Tailscale Serve self-heal: once Serve has published this
  agent, that fact latches (flag file, survives restarts). If
  Tailscale is Running and the 443 mapping is gone, the agent
  re-publishes it with the fixed command
  `tailscale serve --bg http://127.0.0.1:<port>`, at most once
  per 5 minutes, and verifies. A 443 handler belonging to
  something else is a conflict: never stolen, reported in
  health, dashboard and doctor. tailscaled down and logged
  out are named plainly in all three, with the honest limit:
  starting the Tailscale service needs admin and the agent
  cannot do it.
- Relay status in health, dashboard and doctor: configured,
  last successful poll, last error with time. Persisted to
  relay-status.json so doctor reports it with the agent
  stopped. A dead relay is no longer silent.

### Fixed
- Watchdog hardening: the health poll has one total 8 s
  deadline (a trickling dashboard could stretch per-read
  timeouts for minutes), panic hooks write watchdog and agent
  panics to watchdog.log and agent-console.log, the watchdog
  loop survives a panicking iteration via catch_unwind, log
  writes are mutex-guarded, a restart is counted only after
  the spawn succeeds (failed spawns back off without inflating
  the count), and a refused breakaway-from-job spawn falls
  back loudly in the log instead of silently.

## v1.1.6

### Fixed
- Intentional Exit can no longer be undone by a watchdog
  respawn: the stop flag is written atomically with read-back
  verification and errors propagate (tray and dashboard stay
  alive on a failed write instead of exiting into a respawn),
  the watchdog rechecks the flag immediately before respawn
  and before exe handover, and a watchdog-spawned agent
  (`--supervised`, also used by the update restart) exits
  without clearing an active stop flag. A fresh empty flag is
  honored as a torn write, not deleted as stale.
- No console is allocated at agent start, so there is no
  AllocConsole flash and no Windows Terminal window to hide:
  output goes to `agent-console.log` until tray Open terminal
  allocates the real console and replays the log tail. Hide
  terminal and the window X detach back to the log file.
- Ctrl+C and Ctrl+Break in the shown terminal no longer kill
  the agent; tray Exit is the way out.
- The pairing key is never printed to any console (a failed
  AllocConsole previously fell open to a visible print); the
  dashboard shows it once with a TTL.
- Flaky relay test: the sealed-job test substring-searched raw
  base64 ciphertext for plaintext words like "health" and
  "ok", which random ciphertext can spell. Leak checks now
  run on parsed job fields and hyphenated markers that cannot
  appear in standard base64, and test sockets have timeouts.

## v1.1.5

### Fixed
- Child spawns get null stdin by default: inherited dead
  console stdin made PowerShell spawns fail with os error 50
  after tray detach, which broke self-update from v1.1.3.

## v1.1.4

### Fixed
- Tray Open terminal now shows the real agent console window
  (v1.1.3 used a custom log window); closing it hides back to
  the tray and the agent keeps running.
- Child processes never flash terminal windows:
  CREATE_NO_WINDOW on shell, hooks, jobs, tunnel, update and
  sandbox spawns. Watchdog frees its console at logon,
  elevated relaunch and update restart start hidden, shortcut
  starts minimized.
- Zero compiler and clippy warnings on the Windows target:
  deprecated aes_gcm from_slice replaced, dead code deleted
  or cfg(test), shared sealed module allowance narrowed to
  the two bins.

## v1.1.3

### Added
- Tray console: the agent starts hidden in the tray with no
  console window on the desktop. Tray menu Open terminal shows
  the log window, its close button hides it back to the tray,
  and tray Exit stops the agent fully (watchdog stays down).
  `--console` keeps the old visible console for debugging.

## v1.1.2

### Fixed
- Rejected dashboard writes show a banner and are logged;
  fetch callers keep 403 JSON, forms redirect with notice.
- Pending then Take then Return no longer grants control
  without Allow. Owner PIN gates Allow, Return, overlay off.

## v1.1.1

### Fixed
- Dashboard control buttons match the session state: Allow/Deny
  only while pending, Take control while agent_controlling,
  Return control after takeover. No stale Allow in Turbo.
- Dashboard form writes accept Origin: null with Sec-Fetch-Site
  same-origin (CSRF still required) and a forbidden form write
  redirects back to the dashboard instead of raw JSON.

## v1.1.0

### Added
- Muse agent cursor overlay (AnyDesk style): a click-through
  topmost label follows agent GUI actions (click, typing,
  scroll, move) and hides after 1.5 s idle. Excluded from
  screenshots where Windows allows (WDA_EXCLUDEFROMCAPTURE).
  Dashboard toggle, on by default.
- Control session: the first GUI action asks Allow in the
  overlay pill and dashboard (120 s wait, Deny blocks GUI
  until the next request). Turbo with the persistent
  checkbox acts immediately with no prompt, overlay only.
- Take control back any time: overlay pill button, dashboard
  button, or Ctrl+Alt+M. GUI input then refuses with
  paused_by_user until Return control. Reads, files and
  shell keep running. Health reports overlay/control state.
- Honest limits: the overlay may not show over exclusive
  fullscreen games or the UAC secure desktop.

## v1.0.1

### Fixed
- Dashboard timeline now scrolls inside its own panel
  (max-height 480px, styled scrollbar) instead of
  stretching the whole page with 100 events. The kind
  filter, thumbnails toggle and Refresh stay fixed
  above the scroll area.
- Allowlist folders moved to the right column under
  Watchdog, balancing the dashboard columns.

## v1.0.0

First stable release. API v1 is the contract (docs/API.md);
57 tools over REST and MCP. This release is a version and
honesty milestone, not a claim that every planned item
shipped: the limits below are part of the release.

### Changed
- Version 1.0.0 in the agent, MCPB manifest, installer pin
  and site. The MCPB manifest repository field is now the
  schema v0.4 object form (`type` plus `url`).
- Installer: verifies the answering dashboard is this agent
  at the pinned version, clears a StartupApproved block on
  autostart, backs up the previous exe before an upgrade
  replace and reports restore state truthfully on failure.
  The pinned SHA-256 is filled in a follow-up commit on main
  after the release build; until then the pinned install
  fails closed and installs nothing.
- Uninstaller exits nonzero and prints no success line when
  the install folder remains.
- CI: checkout credentials are not persisted, the release
  step fails on unmatched asset files, SHA256SUMS.txt is in
  the build provenance attestation subjects, Dependabot
  covers Cargo and GitHub Actions, and a scheduled weekly
  cargo audit runs even when nothing is pushed.
- Docs and site state the install flow end to end (Tailscale
  required for the Muse cloud connector, installer side
  effects, scoped keys preferred over the master key) and
  the limits below wherever they are relevant.

### Known limits
- SignPath application not submitted (owner-only step), exe
  unsigned, SmartScreen warns, no SignPath attribution.
- Sandbox level 3 is a fail-closed gate, not isolation;
  level 2 is not a boundary against a malicious shell.
- Phone approve not implemented; dashboard localhost only.
- Blind relay does not cover the Muse cloud connector
  (issue #5); sealed envelopes need the proxy client.
- Pairing and scoped keys have no expiry; revoke or rotate.
- Cold reboot autostart recovery not yet proven end to end.

### Breaking and behavior changes
- Relative file paths resolve from the home directory, never
  from the agent process working directory; a leading `~`
  means home too. `run_command`, `job_start` and `term_start`
  `cwd` is optional and defaults to the first allowlist root,
  else home.
- `.env`, `.env.*` variants (except `.env.example`,
  `.env.sample`, `.env.template`) and secret-shaped files
  (key extensions and prefixes, credential stores) are
  hard-denied in every mode including Turbo, and denied names
  are omitted from listings and searches instead of shown.
- `cmd /c` or `/k` and `powershell`/`pwsh` with `-Command`,
  `-EncodedCommand` or `-File` wrappers count as destructive
  even when the inner command looks benign: they need an
  approval card in Auto (and Approve), and allow rules or
  session approvals cannot skip it. Turbo still skips cards.
- `term_stop` discards unread output and frees the session
  slot at once; read before stopping to keep the output.
  `term_read` returns one page (default 64 KiB, optional
  `limit` up to 256 KiB) with `has_more` and `next_offset`
  instead of the whole retained buffer.
- Terminal sessions spawned under a sandbox policy that no
  longer matches are stopped on a mode change, a sandbox
  level change and the persistent-Turbo toggle; Observe and
  the kill switch stop every session.
- Dashboard routes answer only the exact Host
  `127.0.0.1:<port>` or `localhost:<port>`: a bare
  `localhost`, `[::1]:<port>` or another port is treated as
  remote API traffic and cannot reach the dashboard.
- A pairing or client key shown in the dashboard expires
  from display after 600 seconds. The key itself stays valid
  until revoked or rotated; only the shown copy goes away.
- An unknown mode string in config fails closed to Observe
  at load, including with persistent Turbo set, and a scoped
  client key with the reserved id `master` (or a duplicate
  id) is dropped at load; the master key and the remaining
  scoped keys keep working.
- Relay jobs queued for 600 seconds expire and are never
  handed to the agent, so a stale call cannot execute after
  the client gave up.
- `job_cancel` is honest: a finished job returns its real
  state instead of a cancel claim, `cancelled: true` means
  the kill landed, and a job that could not be killed
  returns an error saying it is still running.
- The pinned installer refusing to run while its SHA-256
  placeholder is empty is the existing fail-closed
  mechanism, not a new break: use install.ps1 from main
  after the hash follow-up commit.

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
