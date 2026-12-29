# Roadmap

Unofficial project, not affiliated with Meta. Versions are plans, not
promises. Each version lists its exit criterion: the thing that must be
true before the next version starts.

## v0.1.x Prototype (shipped as prereleases v0.1.0 and v0.1.1)

- [x] Rust agent bound to 127.0.0.1 only, port 8765 by default
- [x] Pairing key generated on first run, only its SHA-256 hash stored,
      rate limiting after repeated bad keys
- [x] Modes Observe, Approve (default), Auto and Turbo with dashboard
      approval cards, session grants, Turbo timer and kill switch
- [x] File tools and run_command inside an allowlist, hard-deny
      sensitive paths in every mode, traversal and symlink escapes
      rejected
- [x] GUI screenshot, click, type, key, move and scroll, with an
      internal frame buffer and auto watch (no streaming endpoint)
- [x] Localhost dashboard with approvals, allowlist editor and action log
- [x] One-command installer with SHA-256 verification
- [x] GitHub Actions Windows build, prerelease with SHA256SUMS.txt
- [x] First test on a real Windows PC: install, pairing, screenshot
      (2026-12-15). Click accuracy at 125 and 150 percent scaling still
      unverified

Exit criterion: the agent installs with one command and answers health,
file and screenshot calls on a real PC.

## v0.2.x Connection (Tailscale Serve, shipped v0.2.0 and v0.2.1)

Decision 2026-12-15, revised the same day after the live test: the
Cloudflare Quick Tunnel shipped in v0.2.0 does not work from the Muse
cloud. Cloudflare answers Muse cloud requests to quick tunnels with
403 "Your request was blocked", from both the API egress and the cloud
browser. Tailscale Serve is the working transport, verified live.

- [x] Agent runs cloudflared itself: pinned official release 2026.12.0,
      SHA-256 verified before execution (experimental since v0.2.1,
      off by default, dashboard carries the block warning)
- [x] Remote access exposes only the /v1/ API. Requests with a
      non-local Host get 404 outside /v1/, so the dashboard stays
      localhost-only
- [x] Dashboard Connection section leads with Tailscale Serve setup
      and detects Tailscale status and MagicDNS name when present
- [x] Pairing walkthrough in the README and docs/CONNECT.md, connector
      helper on the Muse side
- [x] End-to-end test from the Muse cloud VM to a real PC,
      2026-12-15: health, windows, screenshot 1350x1080, file read and
      write, PowerShell command, Turbo, .ssh hard-deny
- [x] v0.2.1 live-test fixes: installer launches the agent detached
      and verifies the dashboard, hard-deny returns clean 403, pairing
      key rotation in the dashboard, write_file content alias,
      dashboard design pass
- [x] v0.2.2 dashboard refresh fix: dynamic fragments poll in place
      instead of a full page reload, so open sections, typed input and
      a freshly rotated pairing key survive the refresh cycle
- [x] v0.2.3 Turbo is bypass permissions: no approvals and no
      allowlist confinement, whole disk reachable, hard deny on
      sensitive paths stays in every mode
- [x] v0.2.4 MUSE.md: setup instructions for other Muse agents,
      linked from the README

Exit criterion met: Muse in the cloud reads and writes a file and
takes a screenshot on the PC, with Approve mode asking first.

Known Tailscale limit: the user needs a Tailscale account and the
Muse device approved in the tailnet. That is accepted until the own
relay exists.

## v0.3.0 Terminal (shipped)

Pulled forward by the user on 2026-12-15: streamed command output was
planned for v0.4.0. Terminal sessions take v0.4.0, GUI reliability
moves to v0.5.0.

- [x] Live Terminal in the dashboard: run_command output streams in
      as it runs, prompt line with cwd, status pill, duration,
      copy-output, auto-scroll that pauses when reading history
- [x] Terminal scrollback is memory only (last 20 commands, 256 KB
      output each), Clear button, never on the API or in the log
- [x] Hard deny answers clean 403 on every path, including a denied
      folder that does not exist (live v0.2.4 returned 500 there)

Exit criterion: the user watches a cargo build stream in the
dashboard Terminal while Muse runs it from the cloud.

## v0.4.0 Terminal sessions (shipped)

Today every run_command is a fresh PowerShell: cwd and environment
variables do not survive between calls, an interactive prompt (y/n)
hangs until the timeout, and Muse gets output only after the command
ends or by polling a log file. A native harness keeps one PTY session
for the whole job. This release closes that gap.

- [x] One long-lived PowerShell session per agent over Windows
      ConPTY (CreatePseudoConsole), cwd and env persist between calls
- [x] Send input to a running command, so interactive prompts can be
      answered; input text is never written to the persisted log
- [x] Read output incrementally with a cursor/offset, so Muse polls
      only new output instead of the whole scrollback
- [x] Ctrl+C and cancel for a running command, session restart when
      the shell dies or wedges
- [x] Dashboard Terminal shows the same session live, not a replay
- [x] Approval modes apply to session start and to each input in
      Approve mode; hard deny unchanged; run_command stays for
      one-shot calls
- [x] Multiple named sessions (v0.4.5: optional `name` on every
      term_* tool, default session unchanged, at most 4 sessions)

Exit criterion: Muse sets a variable and changes directory in one
call, answers a y/n prompt in the next, and interrupts a hung command
without restarting the agent, all in the same session the user sees
in the dashboard.

## v0.4.x Harness depth: caps become paging, not walls

Current caps, honest until this ships: read_file 1 MB, write_file
8 MB, command output 256 KB, run_command timeout 600 s. Big logs
and files get cut. The fix is paging and search, not bigger caps.

- [x] Chunked read_file with offset and length, total size reported
      (v0.4.1)
- [x] Chunked and append write_file, so files over 8 MB are written
      in pieces (v0.4.1)
- [x] Command output paging by offset with total size, run_command
      results via command_output and terminal session scrollback via
      term_read (v0.4.1)
- [x] Content grep inside the allowlist, so big files are searched,
      not dumped into context (v0.4.1)
- [x] Long commands as background jobs with poll and cancel,
      replacing the 600 s ceiling as the only way to run them
      (v0.4.4: job_start, job_status, job_output, job_cancel, no
      lifetime cap, at most 8 running, jobs die with the agent)
- [x] Patch-style edit_file with diff preview in Approve mode
      (v0.4.1)
- [x] Self-update from GitHub releases with SHA-256 verification,
      moved earlier from v0.6.0 by user choice 2026-12-15 (v0.4.1)
- [x] Process list and kill (v0.4.4: list_processes with filter,
      kill_process approval-gated, system and agent pids refused)
- [x] File change watching (v0.4.5: watch_start, watch_poll with
      wait_ms, watch_stop; snapshot polling, created/modified/deleted
      events, hard deny inside the tree, caps on watchers and entries)
- [x] Self-update watchdog restart fix (v0.4.5: the live 0.4.3 to
      0.4.4 update swapped the exe but never restarted, because the
      default Restricted execution policy refused watchdog.ps1;
      the watchdog now spawns with -ExecutionPolicy Bypass, process
      scope only, detached, and logs to update/watchdog.log)

Exit criterion: Muse can do a full edit, build and test loop on the PC
without the user touching the keyboard, and a 50 MB log is paged or
grepped, never truncated silently.

## v0.5.0 GUI reliability: elements, not pixels (shipped)

Clicks were by screenshot coordinates and capture was GDI BitBlt
(a 1350x1080 PNG was 634 KB live). Each GUI step cost a screenshot,
a think and a click, and landed where the pixels said, not where the
control is.

- [x] UI Automation tree with element ids, click and type by element
      (Invoke and Value patterns first), coordinates only as fallback
- [x] DXGI Desktop Duplication capture with GDI BitBlt fallback
      (rotated monitors and DXGI failures fall back, the screenshot
      answer names the backend)
- [x] JPEG scaled screenshots (`format`, `scale`, `quality`,
      `monitor`), PNG still the default
- [x] Batch action sequences in one request (GUI actions only,
      capped, stops on error and on the kill switch)
- [x] Clipboard read and write (text, content never logged)
- [ ] Multi-monitor and DPI verification at 100, 125 and 150 percent
      on real hardware: monitors and per-monitor DPI are reported
      and coordinates are physical pixels, but the two-monitor
      mixed-scaling click test still has to run on a real PC

Exit criterion: clicks land on the intended element on a two-monitor PC
at mixed scaling, verified on real hardware. Code shipped in v0.5.0;
the hardware verification is the remaining step.

v0.5.1 fixes the self-update watchdog spawn: the detached-process
flag made PowerShell die before the script's first line on a real
PC (swap ok, no log, no restart, reproduced live 2026-12-15).
The watchdog now spawns hidden in a new process group with
breakaway-from-job, null stdio, and a first-log-line check with
one retry. Screenshots also report `capture_fallback_reason`
when DXGI falls back to GDI, and the DXGI acquire retries once
on a static desktop.

v0.5.2 fixes DXGI capture never engaging: D3D11CreateDevice was
called with an explicit adapter plus HARDWARE/WARP driver type,
which is E_INVALIDARG; with an adapter the type must be UNKNOWN
(proven live 2026-12-15 on Intel UHD, duplicate and acquire then
succeed). Device failures now name the adapter in
`capture_fallback_reason` instead of a bare no-outputs message.
It also adds persistent Turbo: a dashboard checkbox ("I understand
what I am doing: keep Turbo on after restarts and updates"), off
by default, stored in config, dashboard only. Kill switch still
drops to Observe immediately for the current run and persistent
Turbo re-applies on the next start.

Releases are full GitHub releases since v0.5.0, no longer
prereleases. The installer and self-update already read the release
list, so they include full releases unchanged.

## Windows boundaries: fixable and not

Honest split, so nobody waits for a fix that cannot exist:

- Admin windows do not take input from a normal process (UIPI).
  Fixable only by an optional elevated agent mode: user opt-in in
  the dashboard, off by default, separate security audit before it
  ships. Planned with v0.6.0 polish, not promised before the audit.
- Fullscreen capture uses Windows Graphics Capture since v0.8.0,
  with DXGI and GDI behind it.
  DRM-protected content stays black by design, on every capture API.
- The UAC prompt, the login screen and Ctrl+Alt+Del live on the
  secure desktop. No user-mode agent can see or automate them, and
  this project will not try. Permanent limit, not a TODO: when a UAC
  prompt appears, the user clicks it.

## v0.6.0 Polish (shipped)

- [x] Tray icon with mode indicator: mode-colored dot, tooltip,
      menu with open dashboard, kill switch to Observe, quit
- [x] Autostart toggle: per-user HKCU Run key, off by default,
      dashboard asks once and keeps the toggle; health reports it
- [x] Self-update from GitHub releases with hash verification
      (shipped early in v0.4.1)
- [ ] Code signing: not shipped. A self-signed certificate does
      not remove SmartScreen, so shipping one would be theater.
      The free route is SignPath Foundation for open source
      projects: application, build provenance review, reputation
      still builds over downloads. Until accepted, releases are
      unsigned and SHA-256 verified, README says so plainly.
      Application package prepared 2026-12-15 in docs/signing.md
      with a disabled signing workflow skeleton; submission needs
      the owner, and the remote-control nature of the agent is an
      honest eligibility risk (issue #1)
- [x] Optional elevated agent mode, opt-in, after its own audit:
      dashboard checkbox, off by default, relaunch through the UAC
      prompt the user approves, health reports elevated state,
      hard deny unchanged, startup never prompts by itself
- [x] Dashboard design pass (v0.2.1, more polish welcome)

Exit criterion: install and update need no manual steps. Met for
updates with persistent Turbo. No SmartScreen warning is NOT met:
that waits on SignPath acceptance or a paid certificate, and this
roadmap will not pretend otherwise.

## v0.7.0 MCP adapter (shipped)

The own relay planned here needs a public server to host it, and
there is none, so v0.7.0 is the MCP adapter instead. The relay
moved to later ideas as a self-host design (issue #5); Tailscale
Serve stays the working transport.

- [x] MCP Streamable HTTP endpoint `/mcp` inside the same agent:
      initialize and server/discover, tools/list with JSON schemas
      for every tool plus health, tools/call, notifications
      acknowledged with 202, GET refused with 405 (stateless, no
      server stream)
- [x] Same pairing key, modes, allowlist, hard deny and dashboard
      approvals as REST, through one shared tool execution path
- [x] Origin validation against DNS rebinding, loopback bind
      unchanged, remote traffic limited to /v1/* and /mcp by the
      host guard, dashboard stays localhost-only
- [x] Screenshots as MCP image content, Claude Code and Cursor
      config examples in the README

Exit criterion: a second client besides Muse drives the agent
through MCP with the dashboard mode still ruling every call.

Crypto agility stays as recorded under v0.2.x: algorithm choices
are named in the `crypto` block of config.json, and the
pqc-anything scan found no quantum-vulnerable crypto in the agent.

## v0.8.0 Windows Graphics Capture (shipped)

- [x] WGC capture backend per monitor, composed into the virtual
      screen like DXGI, so monitor crop, scaling and the frame
      buffer are unchanged. Cursor is not baked in, the capture
      border is off where the OS supports it (Windows 11)
- [x] Fallback chain WGC, then DXGI, then GDI. `capture_method`
      reports `wgc`, `dxgi` or `gdi` honestly and
      `capture_fallback_reason` names why earlier backends were
      skipped. Partial WGC coverage falls through instead of
      shipping a half-black frame

Exit criterion: a fullscreen or borderless game screenshots
through WGC on a real PC, with the desktop path unchanged.

## v0.8.1 Self-reviving watchdog (shipped)

- [x] Same exe as supervisor (`--watchdog`): agent spawns it at
      startup, autostart starts it first, single instance by named
      mutex, polls the dashboard on 127.0.0.1 every 15 s
- [x] Dead or hung agent restarts after three failed polls, hung
      pid killed only when its image is the same exe, backoff and
      a cap of 10 restarts per hour, every restart logged to
      `watchdog.log` in the agent folder
- [x] Intentional stop stays stopped: tray Quit and the dashboard
      stop button write `watchdog-stop.flag`; manual launch
      re-arms; kill switch to Observe never stops the watchdog
- [x] Self-update coordination: pause flag before the swap, update
      watchdog keeps owning that restart, supervision hands over
      to the new exe after the update
- [x] Dashboard Watchdog section and health `watchdog` field:
      running, pid, restart count, last restart

Exit criterion: kill the agent on a real PC with nobody present
and health answers again within about a minute, in the same mode
(persistent Turbo included), with the restart in `watchdog.log`.

## v0.8.2 Binary transfer and screenshot region (shipped)

- [x] `read_file` and `write_file` take `encoding: "base64"` for
      binary chunks (zip, DLL) with raw-byte paging and append;
      deny, allowlist, approvals and caps unchanged in meaning
- [x] Screenshot `region` crop in physical screen pixels,
      clamped server-side, actual region reported in the answer
- [x] MUSE.md accuracy pass: cwd requirement, binary chunking,
      region crop, watchdog live kill test (about 45 s revival),
      full 43-tool list checked against the registry (count at
      that release; 57 tools in v1.0.0)

Exit criterion: binary roundtrip with zero bytes and a region
screenshot verified live on a real PC after self-update.

## v0.9.0 Agent usefulness (shipped)

- [x] `find_element` read tool (REST and MCP, Observe allowed):
      server-side UI Automation search by name, control type and
      automation id substrings, capped results with the same
      stable ids ui_tree issues, so agents stop paying tokens
      for a full tree to find one button
- [x] `ui_tree` optional `query` filter with the same matching,
      backward compatible; visited count and truncation reported
      honestly
- [x] Health `resources`: CPU percent sampled between calls,
      memory used and total, system drive free and total, agent
      uptime; one line in the dashboard header, Win32 counters
      only, no new dependency
- [x] Tool count 44 in README, MUSE.md and the MCP registry
      test, so the lists cannot drift silently

Exit criterion: find_element on a real desktop returns matches
with ids click_element accepts, and health resources read sane
numbers after self-update.

## v0.10.0 Harness gaps, quick wins (shipped)

- [x] Honest shell boundary in README and SECURITY.md: hard deny
      binds the file tools, shell runs as the user; Auto detector
      is token-based (aliases, .NET file APIs, encoded commands,
      secret paths route to Approve)
- [x] File checkpoints before write, edit and delete (newest 50,
      64 MB) with `undo_last` tool, REST and MCP
- [x] Approval rules with patterns: persisted allow and deny
      rules in the dashboard, deny wins; session approvals
      remember tool plus pattern, not just the tool
- [x] Token economy: `read_file` line_numbers, `grep_files`
      regex and context_lines, `list_dir` depth and filter
- [x] Tool count 45 in README, MUSE.md and the MCP registry test

Exit criterion: undo roundtrip on a real PC after self-update,
and a secret-reading shell command asks in Auto.

## v0.10.1 Pinned installer and uninstaller (shipped)

- [x] install.ps1 pinned to a concrete release version and its
      SHA-256 in the script; never newest, never prerelease;
      `-Version` override for a conscious different choice
- [x] uninstall.ps1: confirmation prompt, stops agent and
      watchdog from the install dir only, removes autostart,
      desktop shortcut and the install folder, reports each step

Exit criterion: a fresh install from the pinned script verifies
the pinned hash, and uninstall leaves no process, Run entry,
shortcut or folder behind.

## v0.10.2 Setup friction fixes (shipped)

- [x] Installer stops a running agent and watchdog, waits, retries
      the copy, verifies the installed hash, never claims success
      on a failed copy; docs say update via installer or
      self_update, never manual exe copy over a running agent
- [x] Empty pinned hash fails closed with a clear message; CI
      checks the pin against Cargo version and tag
- [x] Dashboard Connection checklist with live step statuses,
      Serve probe and Copy hostname button for the connector card
- [x] MUSE.md: setup sequence on one screen, one command per
      step, mode reported once, screenshot test warns and
      deletes, existing key rotation path spelled out
- [x] SmartScreen friction documented honestly, SignPath stays
      the owner's application step

Exit criterion: a fresh setup by another Muse hits no silent
failure and no repeated warning.

## v0.12.0 P0 and quick wins (shipped)

Platform, UX and supply chain slice:

- [x] Truthful autostart: Run entry path and --watchdog flag plus
      the StartupApproved switch Windows honors, states on, off,
      disabled_by_windows, stale_path and no_watchdog_flag in the
      dashboard; enabling rewrites both registry values
- [x] Boot id helper (wall clock minus uptime) and a stop flag
      scoped to one boot: a pre-reboot stop no longer silently
      disables autostart forever, stale flags are cleared and
      logged, stopped status reports not running at once
- [x] Agent revives a dead watchdog while it runs; cold start
      spawns the agent on the first failed poll; polling is 15 s
      healthy and 2 s while down, revival in about 20 s
- [x] Dashboard Copy setup prompt carrying the exact hostname,
      Tailscale checklist re-probes every minute with no agent
      restart, approval cards show full text, session pattern and
      an exact auto-reject countdown
- [x] Supply chain: actions pinned by verified commit SHA, no
      third-party toolchain action, cargo audit gates build and
      release, release workflow runs tests before building, build
      provenance attestations on release exes, Windows version
      resource linked best-effort
- [x] docs/clients.md for every client variant, connector/
      template and SKILL.md for the Muse side
- [x] --doctor and --version
- [x] Deny rules block equivalent tools (batch_edit, undo,
      job/term shell, batch inner actions, health, MCP jobs);
      self_update always cards in Approve and Auto; shell
      commands persist redacted only; corrupt job journal
      quarantines with ids preserved and degraded health

Exit criterion: kill the agent or the watchdog on a real PC and
health answers again in about 20 s; disable autostart in Task
Manager and the dashboard says disabled_by_windows, not on.

## v0.13.0 Setup wizard and timeline replay

First-run friction and after-the-fact visibility, without
widening any permission:

- [x] First-run setup wizard in the dashboard: what it does,
      mode choice with an Observe-first trial, allowlist,
      Tailscale checklist, pairing key, final check. Writes
      the normal dashboard settings only; closing it keeps
      defaults; existing installs can hide the wizard panel.
      First run is about 5 minutes and 4 physical actions
- [x] Timeline replay: local journal of tool calls, mode
      changes, approval decisions and checkpoints in the
      dashboard, newest first, filterable by kind. Same
      redaction as actions.log (command summaries redacted,
      typed and clipboard content by length only, no secrets,
      no file contents). Retention caps: 2000 events, 8 MB,
      oldest dropped first. Dashboard-local only, never on
      the API or through the relay
- [x] Timeline screen thumbnails opt-in, off by default,
      dashboard toggle only, capped at 100 files and 16 MB,
      oldest dropped first
- [x] Update journal: self-update stages (started,
      downloaded, verified, swapped, first-health-ok,
      rolled-back) in update-journal.json, previous exe kept
      7 days, retry after failure, atomic config saves with a
      current-config backup mirror
- [x] MUSE.md rewritten as verifiable framing: owner paste
      is the owner's instruction, audit first then install as
      two phases, Observe-first trial, one-command uninstall,
      key handling, and a "For reviewing agents" section with
      grep checks and expected results for hard deny, no
      telemetry, dashboard local-only origin guard, relay
      limits and log redaction

Exit criterion: a fresh install reaches a passing harness test
through the wizard with 4 physical actions, and after the
session the owner can replay every call and approval from the
local timeline, with thumbnails absent unless opted in.

## v0.14.0 Sandbox levels 1-2, apply_patch, hooks, plan approval

- [x] Sandbox level 1 (default in Approve/Auto): job object
      containment, kill on close, process cap, clean env on all
      shell paths (run_command, jobs, terminal); failure refuses
      the call, never retries unsandboxed; Turbo unchanged
- [x] Sandbox level 2 (dashboard opt-in): write-restricted token,
      writes gated by restricted SID ACLs; reads and network open
- [x] apply_patch multi-file transaction with diff preview,
      checkpoints and rollback
- [x] PreToolUse/PostToolUse hooks, dashboard-configured only,
      redacted payload
- [x] Plan approval: one card for a listed plan, budget and
      expiry, deny and destructive override

Exit criterion: shell in Approve/Auto never spawns outside the
job, and a plan-covered session runs without per-call cards
while a deny rule still hard-blocks.

## v1.0.0 (shipped with the limits below unchecked)

- [x] Stable API v1 promise and docs/API.md (v0.17), 57 tools
- [x] MCP progress notifications and cancellation (v0.11.0, SSE)
- [ ] Windows sandbox level 3 isolation for shell in Approve
      and Auto (dedicated users, firewall, broker proxy);
      Turbo stays bypass by explicit choice. v1.0.0 ships
      only the fail-closed gate and proof checklist,
      docs/SANDBOX-LEVEL3.md. Level 2 is not a boundary
      against a malicious shell command.
- [ ] Code signing: SignPath application not submitted,
      owner-only step, exe unsigned, SmartScreen warns, no
      SignPath attribution.
- [ ] Phone approve: not implemented, dashboard
      localhost-only.
- [ ] Blind relay for the Muse cloud connector (issue #5):
      sealed envelopes cover proxy clients only.
- [ ] Key expiry: pairing and scoped keys work until
      revoked or rotated.
- [ ] Cold reboot autostart recovery proven end to end on a
      real PC.
- [ ] Public tunnel or relay mode hardened after a separate
      security audit
- [ ] Full docs

Exit criterion: the API is documented and versioned. The
unchecked items above are not part of the v1.0.0 claim.

## v0.15.0 Stdio bridge, scoped keys, repo map, diagnostics

- [x] `--mcp-stdio` bridge to the running agent, MCPB bundle in
      the release, key from environment or OS keychain only
- [x] Scoped per-client keys (read, gui, files, shell, admin,
      full), dashboard create and revoke, session approvals and
      plans bound to their client
- [x] repo_map read tool, tree plus heuristic symbols
- [x] Post-edit syntax diagnostics in edit answers, not an LSP
      client (docs/DIAGNOSTICS.md)
- [x] Blind relay design spike (docs/RELAY-BLIND.md), relay URL
      https enforced; blind itself waited for a client encryptor (shipped
      v0.16.0 for proxy clients, not the Muse connector)

## v0.16.0 Blind relay sealed envelopes, P2 hardening

- [x] Sealed envelope (X25519 + HKDF-SHA256 + AES-256-GCM)
      agent decrypt, relay opaque queue, muse-relay proxy
      client encryptor, sealed-only mode, replay cache
- [x] P2: repo_map junction and bounded collect, diagnostics
      pipe timeout and PATH canonical check, stdio bounded
      line read, screenshot revoke recheck, client key id
      collision regeneration

## Later ideas, not promised

- Own relay, self-hosted: shipped v0.11.0; blind sealed
  envelopes shipped v0.16.0 for proxy clients. Hybrid
  X25519MLKEM768 pairing and forward secrecy remain future
  work; no hosted relay is promised
- Multiple PCs under one Muse
- Linux and macOS agents
- Optional WebRTC live view in the dashboard

## v0.11.0 Structural (shipped)

- [x] axum/tokio async HTTP replacing tiny_http, same guards
- [x] MCP SSE progress notifications and cancellation
- [x] main.rs split into config, dashboard, tools, server modules
- [x] pwsh preferred over Windows PowerShell 5.1 when installed
- [x] Approval balloon toast and tray blink, tool name only
- [x] Self-host relay binary, agent outbound long-poll, docs

## v0.17.0 Toward v1.0: gate, API, PIN, latency, scaling

- [x] Sandbox level3 spike gate: dashboard naming, health gate
      state, shell refuses, no account creation, proof checklist
- [x] Stable API v1 docs and health api_version
- [x] Owner approval PIN local-only, WebAuthn design-only
- [x] Latency budget and observed p50/p95 in health
- [x] Multi-monitor scaling geometry tests and manual harness
- [x] SignPath packet refreshed, still not submitted;
      submitting is the owner-only step

## v0.18.0 Freefall port: safety gates, readiness, demo, SBOM

Ideas from walidboulanouar/freefall (MIT), clean
reimplementation, docs/FREEFALL-PORT.md. Positioning held:
not another agent app, no own LLM or voice loop.

- [x] dry_run planning at the central gate, guide mode
      dashboard toggle with banner
- [x] readiness.json on start and health, problems with
      plain fixes, --doctor and --doctor --json
- [x] --demo fake desktop, no capture, network or key
- [x] double-Esc kill switch, Pause/Resume GUI with paused
      health flag, kill clears pause
- [x] screenshot if_hash change gate documented and tested
- [x] docs/COMMAND-GRAMMAR.md, docs/BENCHMARKS.md (method,
      no fake numbers), safety gate patterns
- [x] SPDX SBOM from Cargo.lock in release assets and
      SHA256SUMS, attested
- [ ] own LLM or voice loop: rejected by positioning

## v0.18.1 Verifier P2 fixes

- [x] guide and Pause rechecked after the approval card
      wait, before hooks; guide-on bumps the batch epoch
- [x] readiness.json refreshed on mode, kill (dashboard,
      double-Esc, tray) and persistent-Turbo changes
- [x] Pause and guide mode persisted in config.json and
      restored on restart, kill clears persisted pause
- [x] doctor docs honest: extra local fields, stale
      stop-flag cleanup, not paste-safe without redaction
- [x] dry_run null and inner-batch non-booleans fail closed
      as bad_request
- [x] SBOM unique SPDXID per package occurrence in the
      lock file, downloadLocation from
      source, --version checked against the lock root
