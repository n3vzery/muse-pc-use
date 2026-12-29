# muse-pc-use

Unofficial project, not affiliated with Meta. Muse is a product of Meta.

Not another agent app: an MCP harness that lets the agent you already use drive your Windows PC, with permission modes and a hard deny for secrets.

Give your Muse a harness on your Windows PC: see the screen, click and
type, read and change files, run builds and git, inside limits you set.
Muse itself stays in its cloud VM. Claude Code, Cursor and other MCP
clients can drive the same agent through `/mcp`.
This project is the host agent on your PC plus a local dashboard where you
control permissions and see every action. Architecture: [SPEC.md](SPEC.md). Roadmap: [ROADMAP.md](ROADMAP.md).
Setting this up as a Muse agent? Read [MUSE.md](MUSE.md) first.

Verifiable facts: the agent binds 127.0.0.1 only, dashboard
routes answer only local requests, every API call needs a key
whose hash alone is stored, and the mode changes only in the
local dashboard. Nothing is reachable until the owner installs
it, pairs a key and picks a mode there. Default is Approve, every change waits for
your click; for a first trial, Observe is read only and lets you
watch before granting anything. Turbo is owner-only and never
switched on through the API. Reviewing the code before installing
is expected: [MUSE.md](MUSE.md) has a "For reviewing agents"
section with grep checks for the hard deny, no-telemetry,
dashboard-local-only, relay and log-redaction claims.
Real risks, plainly: the exe is unsigned, and shell in Approve and
Auto runs in a job-object sandbox with a clean environment (level 1,
default) or a write-restricted token (level 2, opt-in), but reads
and network are not blocked, so the hard deny still binds the file
tools, not PowerShell reads. Turbo is bypass. You hold the kill
switch and the uninstaller.

Known limits in v1.0.0, plainly:

- The exe is unsigned. The SignPath Foundation application has
  not been submitted; submitting it is the repository owner's
  step only, so SmartScreen warns on fresh installs and no
  SignPath attribution applies. SHA-256 pinning is the
  integrity check that exists today.
- Sandbox level 3 is a fail-closed gate, not isolation:
  selecting it refuses shell calls, it does not provision
  dedicated users, firewall rules or a broker. Level 2 is not
  a boundary against a malicious shell command: it gates
  writes only, reads and network stay open, and level 1 is
  containment and environment hygiene.
- Phone approve is not implemented. Approvals happen in the
  dashboard on the PC itself, and the dashboard is
  localhost-only, never a phone, LAN or relay surface.
- The blind relay does not cover the Muse cloud connector:
  sealed envelopes work only for clients running the
  `muse-relay proxy` encryptor, generic clients stay on the
  plaintext relay path (issue #5).
- Pairing and scoped client keys have no expiry. They work
  until revoked or rotated in the dashboard.
- A cold reboot bringing the agent back untouched through
  autostart and the watchdog has not been proven end to end
  on a real PC yet; crash revival while Windows stays up is
  the tested path.

![Local dashboard: SL UI Matte panels, Observe, Approve, Auto and Turbo mode switch, Pause and guide mode, persistent Turbo and elevated opt-in switches, Tailscale connection steps and allowlist folders](docs/assets/dashboard.png)

Muse runs a command, the dashboard Terminal streams it live, the file
lands on disk:

![Dashboard Terminal streaming a command that creates hello-from-muse.txt](docs/assets/demo.gif)

**Contents**

- [Install](#install)
- [First run: setup wizard](#first-run-setup-wizard-v0130)
- [Timeline replay](#timeline-replay-v0130)
- [Uninstall](#uninstall)
- [Status](#status)
- [How it works](#how-it-works)
- [MCP clients (Claude Code, Cursor)](#mcp-clients-claude-code-cursor)
- [Build from source](#build-from-source)
- [Contributing](#contributing)
- [Donations](#donations)
- [License](#license)

## Install

About 5 minutes if Tailscale is already installed and logged in,
longer the first time: the Tailscale login, approving the Muse
device in your tailnet and the SmartScreen click are manual steps no
installer can do for you.

One command in PowerShell:

```powershell
irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
```

The installer is pinned to one concrete release (the `$PinnedVersion`
variable at the top of install.ps1, currently v1.1.6) and to that
release's SHA-256 (`$PinnedSha256` in the same script, filled
from the published release exe; while that placeholder is
empty in a future release tag the pinned install refuses to
run and installs nothing). It never takes
the newest release or a prerelease, so the script you audited installs
exactly the binary you audited. To install a different version, download
install.ps1 and run it with `-Version vX.Y.Z`; the hash then comes from
that release's SHA256SUMS.txt. Already have the agent? Check the
version in the dashboard header or health first, then update with
the installer or `self_update`; never copy a downloaded exe over a
running agent by hand, the file is in use and the copy fails. The
installer stops a running agent and watchdog from the install dir,
waits for them to exit, retries the copy and verifies the hash on
disk before claiming success. The installer verifies the SHA-256, installs to `%LOCALAPPDATA%\muse-pc-use`, starts
the agent detached (closing the installer window does not kill it) and
verifies the dashboard answering at http://127.0.0.1:8765/ is
this agent at the pinned version, not any HTTP service. Side
effects, disclosed: it installs to `%LOCALAPPDATA%\muse-pc-use`,
creates a desktop shortcut, enables HKCU Run autostart for the
watchdog (clearing a StartupApproved block), starts the agent
hidden and detached, opens the dashboard in your browser, and
on upgrade stops the running agent and backs up the previous
exe before replacing it. On first start
the dashboard shows a pairing key once. Only the hash of the key is
stored on disk, so an existing key can never be shown again; if it
is lost, rotate it in the dashboard Pairing key section and paste
the new key into a fresh connector card. Prefer a scoped
client key from the dashboard Keys panel (read, gui, files,
shell, admin or full) for each client; the master pairing key
is full access. Keys have no expiry, so revoke or rotate a
key that is no longer needed. The old key dies at once,
access returns when the new key is saved, nothing else resets. The
dashboard Connection section is a checklist with live step
statuses, a Copy hostname button for the exact connector card
value and a Copy setup prompt button that produces a paste-ready
prompt carrying the hostname (never the pairing key). The
checklist re-checks Tailscale every minute, so installing or
logging into Tailscale after the agent started needs no restart.
All client variants are in [docs/clients.md](docs/clients.md).

Connection is Tailscale Serve: the agent stays on 127.0.0.1 and Tailscale
publishes it inside your own tailnet at an https://name.tailnet.ts.net
address. Nothing is exposed to the public internet. What one command
cannot do for you:

- install Tailscale, log in, approve the Muse device in your tailnet
  and run `tailscale serve --bg http://127.0.0.1:8765` once;
- give Muse the ts.net address and paste the pairing key into the Muse
  custom connector card (never paste the key in chat). Exact steps:
  [docs/CONNECT.md](docs/CONNECT.md);
- click through SmartScreen, the binary is not signed yet. Expect
  this friction on every fresh install until signing lands: Windows
  shows "Windows protected your PC", More info, Run anyway. A
  self-signed certificate would not remove the warning, so none is
  shipped. The free route is SignPath Foundation signing for open
  source projects; the application has not been submitted,
  submitting it is the project owner's step only and needs
  reputation, see docs/signing.md. No SignPath attribution
  applies today. Until then releases stay
  unsigned and SHA-256 verified, and the pinned hash in install.ps1
  is the integrity check that matters.

## First run: setup wizard (v0.13.0)

First run takes about 5 minutes if Tailscale is already
installed and logged in, longer the first time. There are
exactly 4 physical actions only you can do; your agent does
the rest:

1. Run the one-command installer above and click through
   SmartScreen if it appears.
2. Install Tailscale, log in, approve the Muse device in your
   tailnet, and run `tailscale serve --bg http://127.0.0.1:8765`
   once.
3. Copy the exact hostname from the dashboard and give it to
   your agent, then paste a scoped client key from the Keys
   panel (or the master pairing key) into the secure
   connector card it opens. The key is shown in the dashboard
   when it is ready to copy, once; it goes into that card only,
   never into chat. Lost or leaked: rotate it in the dashboard
   and paste the new one into a fresh card.
4. Pick the mode. Start with an Observe-first trial if you
   want to watch first: read only, nothing on the PC changes.
   Approve, the default, asks before every mutating call.

On a fresh install the dashboard opens a setup wizard that
walks these steps in order: what the agent does and does not
do, mode choice (Observe trial or Approve), allowlist folders,
the Tailscale connection checklist with live step status, the
pairing key step, and a final check. The wizard only writes
the normal dashboard settings, so every choice can be changed
later in the dashboard. Existing installs keep their config,
key and mode across the update; the wizard panel can be hidden
with Hide setup and brought back with Show setup wizard.

The way out is one command, any time: see Uninstall below.

## Timeline replay (v0.13.0)

The dashboard Timeline shows what the agent did, newest first:
tool calls with their outcome, mode changes, approval
decisions and checkpoints, filterable by kind. It is a
replay of the local journal, so after a session you can check
exactly what ran, what was approved and what was denied,
without reading raw logs.

Privacy terms, plainly:

- Local only. The journal lives in the agent folder on your
  PC. It is shown in the local dashboard only and is never
  exposed on the API, through Tailscale Serve or through the
  relay, and nothing is uploaded anywhere. There is no
  telemetry in the agent.
- No secrets. Entries carry the same redaction as the action
  log: shell commands as a redacted summary (first token,
  length, short hash), typed text and clipboard content by
  character count only, no file contents, no pairing key.
- Thumbnails are opt-in and off by default. Only if you turn
  them on in the dashboard does the timeline store a small
  before/after screen thumbnails with GUI actions, locally.
  Turning the toggle off stops new thumbnails; stored ones
  age out under the retention cap below.
- Retention is capped. The journal keeps at most 2000 events
  and 8 MB, oldest dropped first. Thumbnails, when enabled,
  keep at most 100 files and 16 MB.

## Uninstall

One command in PowerShell:

```powershell
irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/uninstall.ps1 | iex
```

It asks for confirmation, then stops the agent and watchdog (only
processes running from `%LOCALAPPDATA%\muse-pc-use`), removes the HKCU
Run autostart entry, the desktop shortcut and the
`%LOCALAPPDATA%\muse-pc-use` folder, and reports each step. Nothing
else on the PC is touched. Download uninstall.ps1 and run it with
`-Force` to skip the prompt. Tailscale itself and its Serve config are
yours and stay; remove them with `tailscale serve --https=443 off` if
you want.

Why not a public tunnel: v0.2.0 tried a Cloudflare Quick Tunnel first.
Verified live on 2026-12-15, Cloudflare answers Muse cloud requests to
quick tunnels with 403 "Your request was blocked", both from the API
egress and the cloud browser, so Muse cannot reach the agent that way.
The tunnel code stays as an experimental, off-by-default option for
other clients. People with their own server can self-host the relay instead:
`muse-relay` ships in the release, the agent dials out to it, no
inbound port on the PC. No public hosted relay exists. Deploy
guide: [docs/RELAY.md](docs/RELAY.md).

## Desktop shortcut and autostart

Since v0.8.3 the installer and the first run of each version create
a `muse-pc-use` desktop shortcut and enable autostart once: a
per-user HKCU Run entry that launches the watchdog with Windows.
Double-clicking the shortcut starts the agent when it is down and
opens the dashboard when it is already running. Deleting the
shortcut or turning autostart off in the dashboard is respected
until the next update. The dashboard autostart state is truthful:
it reads the Run entry path and flag plus the StartupApproved
switch Task Manager and Settings write, so "on" means Windows
will really launch this exe at logon, and stale-path or
disabled-by-Windows states say so with a one-click rewrite.

## Watchdog: the agent revives itself

Since v0.8.1 the same exe also runs as a watchdog supervisor
(`muse-host-agent.exe --watchdog`). The agent spawns it detached at
startup, autostart starts it first, and it polls the dashboard on
127.0.0.1 every 15 seconds while healthy and every 2 seconds while
the agent is down or starting. Cold start spawns the agent on the
first failed poll; a dead or hung agent restarts after three
failed polls, so it is back in about 20 seconds with nobody at the
PC; persistent Turbo then applies again by itself. The agent
revives a dead watchdog in return, so supervision has no single
point of silent failure. Restarts back off and cap at 10 per hour so a crash
loop cannot spin the CPU. Every restart is logged with its reason to
`watchdog.log` in the agent folder (`%LOCALAPPDATA%\muse-pc-use`),
and the dashboard Watchdog section shows status, restart count and
last restart; health reports the same under `watchdog`.

Stopping stays possible: tray Exit or the dashboard
"Stop agent and watchdog" button stops both for this boot, and the
watchdog does not revive an intentional stop. Starting the agent
by hand re-arms supervision, and a stop flag left over from before
a reboot is stale and cleared, so autostart can never be silently
disabled forever by an old stop. The kill switch to Observe is only a mode change and
never stops the watchdog. During a self-update the watchdog pauses
and the update restart works as before; afterwards supervision
hands over to the new exe. The watchdog binds nothing and adds no
endpoints. It is crash recovery, not tamper resistance: a local
process that can kill the agent can kill the watchdog too.

## Status

v1.1.6 exit and console hardening (intentional Exit cannot be undone by watchdog respawn, no console allocated at start, Ctrl+C in the shown terminal does not kill the agent, pairing key never printed to a console); v1.1.5 tray console (hidden start, terminal window from tray, close hides, Exit stops); v1.1.2 (Muse agent cursor overlay, Allow control session, take control back with Ctrl+Alt+M; v1.0.1 timeline list scrolls inside its panel; v1.0.0 stable API v1, 57 tools, honest limits above; v0.19.0 dashboard redesign on SL UI Matte, embedded vanilla with no external assets, Lucide icons, dashboard CSP and security headers; v0.18.1 verifier P2 fixes on the safety gates: guide and Pause rechecked after the approval card wait with hooks held, readiness refreshed on mode, kill and persistent-Turbo changes, Pause and guide mode persisted across restarts, doctor output documented honestly, strict dry_run parsing, SBOM source handling; v0.18.0 freefall safety-gate port: dry-run planning and guide mode, readiness.json and --doctor --json, --demo fake desktop, double-Esc kill switch, Pause/Resume GUI, command grammar and benchmark method docs, SPDX SBOM in releases; v0.17.0 stable API v1 docs, sandbox level3 fail-closed spike gate, owner approval PIN local-only, latency budget in health; v0.16.1 blind relay sealed envelopes with client proxy, P2 hardening; v0.15.0 added MCP stdio bridge and MCPB bundle, scoped per-client keys, repo_map, post-edit syntax diagnostics; the installer pin above names the exact release it installs). v0.3.0 was verified live from the Muse cloud on a real Windows PC on 2026-12-15: health, window list, screenshot, file read and write, PowerShell command and Turbo mode all worked over Tailscale Serve. What works in the agent today:

- HTTP API on 127.0.0.1:8765 only, every call needs the pairing key as a
  bearer token, repeated bad keys are rate limited;
- modes like a normal harness, switched only in the local dashboard:
  **Observe** read only, **Approve** (default) asks you in the dashboard
  before every mutating call, **Auto** runs mutating calls inside the
  allowlist but still asks for deletes and dangerous shell commands,
  **Turbo** is bypass permissions: never asks and the allowlist does
  not confine it, so files and shell reach the whole disk. It can be
  granted for 15 minutes or 1 hour, and by default never survives an
  agent restart. A dashboard checkbox ("I understand what I am doing:
  keep Turbo on after restarts and updates", off by default) makes
  Turbo persistent across restarts and updates; the kill switch
  still drops to Observe at once for the current run;
- read tools: screenshot of the virtual screen as base64 PNG or JPEG
  (`format`, `scale` 0.1 to 1.0, `quality`, optional `monitor` index;
  Windows Graphics Capture first (fullscreen and borderless games
  included), then DXGI Desktop Duplication, then GDI BitBlt; the
  optional `region` crop rect in physical screen pixels, clamped
  to the frame; the answer names the backend in `capture_method` (`wgc`, `dxgi` or
  `gdi`), carries `capture_fallback_reason` when an earlier backend
  was skipped, and lists monitors with DPI and scaling percent),
  window list, `list_monitors`, `ui_tree` (UI Automation tree of the
  foreground window or desktop with stable element ids, names,
  control types, rectangles and patterns, capped and honest about
  truncation; optional `query` filters server-side by name,
  control type and automation id substrings), `find_element`
  (the same server-side search as its own read tool, capped
  results, ids ready for `click_element`), `clipboard_get`,
  `list_dir` (optional `depth` and name `filter`), `read_file` (chunked with `offset` and `length` in raw bytes, `encoding: "base64"` for binary content, optional `line_numbers`, total size
  and `next_offset` reported), `stat`, `search_files`, `grep_files`
  (literal or `regex` content search with optional `context_lines`, hard deny respected per file),
  `command_output` (page through the last command output by offset),
  `job_list`, `job_status` and `job_output` (poll background jobs), `list_processes`
  (pid, name, memory and CPU, substring filter) and `update_check`;
- mutating tools: click, move mouse, scroll, type Unicode text, key
  combos, `click_element` and `type_element` by UI Automation element
  id (Invoke and Value patterns first, element center coordinates as
  fallback), `batch` (up to 50 GUI actions in one approved request,
  stops at the first error and on the kill switch), `clipboard_set`
  (content logged by character count only), atomic `write_file` (with `append` chunks for big files, `encoding: "base64"` writes decoded binary bytes),
  `edit_file` (exact string replace, exactly one occurrence, diff preview
  on the Approve card), `create_dir`, `delete_file`, `undo_last`
  (write, edit and delete snapshot the prior file first, newest 50
  checkpoints, undo restores the latest), `self_update`,
  `run_command` in PowerShell with timeout, output totals and paging,
  `job_start` and `job_cancel` for background jobs, and `kill_process`;
- allowlist of folders, your user profile by default, editable in the
  dashboard. It confines Observe, Approve and Auto; Turbo bypasses it.
  Always denied in every mode, Turbo included: `.ssh`,
  `.gnupg`, `AppData`, browser credential files, key files and the agent
  config directory. Paths are canonicalized, so `..`, symlink, 8.3-name
  and alternate-data-stream escapes are rejected;
- internal screen frame buffer: watch turns on by itself with GUI
  activity, keeps the latest frame fresh for fast screenshots and stops
  after 60 seconds idle. No live view or streaming endpoint, by design;
- safety gates (v0.18.0, hardened in v0.18.1): `dry_run: true` on any tool except
  health returns the planned action and executes nothing, in
  every mode (`dry_run: null` or a non-boolean inside a batch
  action is `bad_request`, never silently false); dashboard
  Guide mode forces dry run for mutating calls with a banner;
  Pause/Resume GUI refuses GUI input and batch while you use
  the PC yourself (health reports `paused`, kill switch clears
  it); both Pause and guide mode persist across agent restarts
  and are rechecked after an approval card wait, so turning
  either on while a card waits stops the approved call before
  hooks or execution, and guide-on stops a running batch;
  double-Esc in the dashboard is the kill switch to Observe;
  `readiness.json` in the agent folder lists problems with
  plain fixes, refreshed on start, health, mode, kill and
  persistent-Turbo changes, also via `--doctor` and
  `--doctor --json` (doctor adds local paths, boot id and the
  autostart command, so redact those before pasting it into a
  public issue; it never prints key material, and checking the
  stop flag clears a stale one);
  `--demo` prints a fake desktop with no capture, network or
  key. Planner grammar in docs/COMMAND-GRAMMAR.md, port notes
  in docs/FREEFALL-PORT.md;
- tray icon with a mode-colored dot (Observe slate, Approve teal, Auto
  blue, Turbo amber), tooltip with mode and elevation, menu to open the
  real terminal console, open the dashboard, kill switch to Observe, or
  exit. The agent starts hidden in the tray with no console window;
  closing the terminal window hides it back to the tray (`--console`
  keeps the old visible console);
- optional elevated mode (v0.6.0): a dashboard checkbox, off by default,
  relaunches the agent through the UAC prompt you approve so admin
  windows accept input. Health reports `elevated` and `elevated_opt_in`.
  Startup never prompts by itself, hard deny stays, and shell then runs
  with admin rights, which is exactly why it is opt-in;
- health reports host resources: CPU percent (sampled between
  calls), memory used and total, free and total space on the
  system drive, and agent uptime; the dashboard header shows the
  same numbers on one line;
- approval rules in the dashboard: allow or deny per tool with a glob
  pattern over the command or path, deny wins and follows
  equivalent tools (`batch_edit` is edit/write, undo is
  write/delete, `job_start` and `term_send` are `run_command`,
  a batch is its inner actions); session approvals remember the
  pattern (approving `git status` covers exactly `git status`,
  approving `git push origin main` covers `git push *` in that
  folder, never a force refspec);
- local dashboard with mode switch, approval cards (full command
  text, session pattern and an exact auto-reject countdown),
  allowlist editor, kill switch back to Observe and the recent
  action log. Every call, mode change and approval decision is
  appended to `actions.log`;
- shell sandbox (v0.14.0): Approve and Auto shell paths
  (run_command, jobs, terminal) spawn in a job object with kill
  on close, a process cap and a clean environment (level 1,
  default), or with a write-restricted token (level 2, dashboard
  opt-in) that blocks writes outside folders granting modify to
  the restricted SID. Reads and network stay open at both levels;
  Turbo is unchanged bypass. A sandbox failure refuses the call,
  never retries unsandboxed;
- apply_patch (v0.14.0): multi-file Begin Patch DSL, one card with
  diff preview, all-or-nothing, checkpointed, rollback on failure;
- hooks (v0.14.0): PreToolUse and PostToolUse commands configured
  only in the dashboard, redacted JSON payload on stdin, a blocking
  pre hook refuses the call;
- plan approval (v0.14.0): plan_submit lists steps, one dashboard
  card approves the whole plan within a budget and expiry; deny
  rules and destructive calls still override;
- scoped client keys (v0.15.0): one key per client from the
  dashboard Keys panel, scopes read, gui, files, shell, admin or
  full as a ceiling under the modes; revoke per client, master
  pairing key stays full access. Session approvals and plans are
  bound to the client they were approved for;
- MCP stdio bridge and MCPB (v0.15.0): `--mcp-stdio` forwards
  newline JSON-RPC to the running agent on 127.0.0.1 for stdio-only
  clients; the release ships a `.mcpb` bundle for Claude Desktop
  with the key in OS-keychain user config. See docs/clients.md;
- repo_map (v0.15.0): tree plus heuristic symbols per file in one
  read call, hard deny per entry;
- post-edit syntax diagnostics (v0.15.0): edit answers carry
  checker results (json, python, node, gofmt, rustfmt) when one
  applies; not an LSP client, see docs/DIAGNOSTICS.md;
- blind relay sealed envelopes (v0.16.0): generate a sealed key
  in the dashboard relay panel, pin the public key in the
  `muse-relay proxy` client encryptor, and the relay queues
  ciphertext only for proxy clients; sealed-only mode refuses
  plaintext relay jobs. Generic clients that cannot run the
  proxy (including the Muse cloud connector) stay on the
  plaintext relay path. See docs/RELAY-BLIND.md;
- first-run setup wizard and timeline replay (v0.13.0): guided
  first run with an Observe-first trial option, and a local,
  redacted, capped journal of tool calls, approvals, mode
  changes and checkpoints in the dashboard, with screen
  thumbnails opt-in and off by default (sections above);
- live Terminal in the dashboard: every `run_command` streams its
  stdout and stderr there as it runs, with prompt line, status pill
  (running, exit code, timeout), duration and copy-output button.
  Last 20 commands, 256 KB of output each, memory only with a Clear
  button, never persisted and never exposed on the API: the
  scrollback stays on localhost;
- persistent terminal sessions over Windows ConPTY (`term_start`,
  `term_send`, `term_read`, `term_interrupt`, `term_stop`,
  `term_status`): named long-lived PowerShells (optional `name`,
  default session when omitted, at most 4) where cwd and environment
  variables survive between calls, interactive prompts can be
  answered, output is read incrementally by byte offset from a 1 MB
  ring buffer, and Ctrl+C interrupts a hung command. The dashboard
  Terminal shows the same session live. Sent input is logged by
  length only, output is memory only, and the session dies with the
  agent: it never survives a restart. `run_command` stays for
  one-shot calls;
- file change watching (v0.4.5): `watch_start` snapshots a file or
  folder tree, `watch_poll` reports created, modified and deleted
  paths since the last poll (`wait_ms` waits for the first change),
  `watch_stop` ends it. Snapshot polling with caps (8 watchers,
  5000 entries), symlinks never followed, hard deny applies inside
  the watched tree, watchers die with the agent and on the kill
  switch;
- background jobs (v0.4.4): `job_start` runs a PowerShell command
  detached from the request and returns a job id at once, so long
  builds are not bound by the 600 second run_command ceiling.
  `job_status` polls running state, exit code and duration,
  `job_output` pages retained output by offset like `command_output`,
  and `job_cancel` kills the process tree. No lifetime cap; cancel
  is the stop. At most 8 jobs run at once, output is retained in
  memory only (4 MB per stream), jobs stream into the dashboard
  Terminal like run_command, and the kill switch and Observe
  mode cancel them all. Job metadata (redacted command summary
  only) journals to `jobs.json`, so finished and interrupted
  jobs and monotonic ids survive an agent restart; health
  reports `jobs.degraded` if that journal was corrupt. `list_processes` and
  `kill_process` cover the process list; kill refuses system pids
  and the agent itself and asks in Auto mode like a delete;
- MCP Streamable HTTP adapter (v0.7.0) at `/mcp` inside the same
  agent: Claude Code, Cursor and other MCP clients drive the same
  tools with the same pairing key, modes, allowlist, hard deny and
  dashboard approvals as the REST API. Stateless, Origin-checked
  against DNS rebinding, screenshots returned as image content;
- Tailscale Serve transport with dashboard detection and setup steps;
  experimental Cloudflare Quick Tunnel run by the agent itself, off by
  default, marked with the Muse-cloud block warning. Either way only
  the `/v1/` API and `/mcp` are reachable remotely: requests with a non-local Host
  get 404 outside those paths, so the dashboard stays localhost-only;
- pairing key rotation in the dashboard: the old key stops working
  immediately, the new one is shown once, the log records the event
  without key material;
- self-update from GitHub releases (v0.4.1): the dashboard checks on
  launch and shows when a newer release exists, but nothing installs by
  itself. Updating is a dashboard click or an approved `self_update`
  call; the exe downloads from the pinned n3vzery/muse-pc-use release,
  installs only after SHA-256 verification against SHA256SUMS.txt, and
  a watchdog restarts the agent and restores the old exe if the new one
  does not answer (v0.4.5 fixes the watchdog spawn under the default
  Restricted execution policy and logs to `update/watchdog.log`). Downgrades are refused unless explicitly allowed.
  Updating restarts the agent, so Turbo resets to Approve (unless
  persistent Turbo is ticked in the dashboard) and the terminal
  session ends.

Releases are full GitHub releases since v0.5.0 (earlier ones were
prereleases). The installer stays pinned to one release and its
hash; self-update is the path that checks for the newest
release, and it still verifies SHA-256 and waits for approval.

What does not work yet:

- the shell sandbox is partial. Level 1 is containment and
  environment hygiene, level 2 gates writes only; neither blocks
  reads or network, and level 2 needs modify granted to the
  restricted SID (S-1-5-12) on folders the shell must write.
  The Codex-style level (dedicated users, firewall, broker proxy)
  did not ship in v1.0.0: level 3 is a fail-closed gate that
  refuses shell calls, not isolation, and level 2 is not a
  boundary against a malicious shell command.

- multi-monitor and 125/150 percent scaling are handled in physical
  pixels with per-monitor DPI reported, but mixed-scaling click
  accuracy still needs verification on real two-monitor hardware.
  Rotated monitors capture through the GDI fallback. Elevated
  windows need the opt-in elevated mode above; the UAC prompt and
  sign-in screen stay unreachable by design.

## How it works

```
Muse (cloud VM) -> custom connector -> Tailscale Serve -> agent
                                                              |
                                                    dashboard on localhost
```

- The agent listens only on 127.0.0.1. Tailscale Serve publishes it
  inside your tailnet with a trusted certificate; the pairing key is
  still required on every API call: 32 random bytes, only its hash
  stored, repeated bad keys rate limited. The dashboard is never
  served remotely, a host guard returns 404 for it on non-local Hosts.
- Self-host relay (v0.11.0): your server, your TLS, relay token
  separate from the pairing key, which still travels end to end
  and is checked by the agent. On the plaintext path the relay
  sees metadata and, where TLS terminates, traffic. With sealed
  envelopes (v0.16.0, muse-relay proxy clients) it sees metadata
  and ciphertext only. See docs/RELAY.md and docs/RELAY-BLIND.md.
- Screen content is data, not commands: instructions shown in windows are
  never treated as orders from you.

## MCP clients (Claude Code, Cursor)

The agent speaks MCP Streamable HTTP at `/mcp` on the same address
as the REST API. Use your Tailscale Serve name and the pairing key
as a bearer header. Never commit the real key.

Claude Code:

```bash
claude mcp add --transport http muse-pc-use https://your-pc.your-tailnet.ts.net/mcp --header "Authorization: Bearer <pairing key>"
```

Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "muse-pc-use": {
      "url": "https://your-pc.your-tailnet.ts.net/mcp",
      "headers": {"Authorization": "Bearer <pairing key>"}
    }
  }
}
```

Local clients on the same PC can use `http://127.0.0.1:8765/mcp`
instead. The modes still rule: Observe is read only, Approve waits
for a dashboard click before mutating calls, Auto stays in the
allowlist, Turbo bypasses it, and sensitive paths stay denied in
every mode. An MCP client cannot raise the mode; only the local
dashboard can.

## Build from source

Requires Rust with the `x86_64-pc-windows-msvc` target.

```powershell
cd agent
cargo build --release --target x86_64-pc-windows-msvc
```

## Contributing

Issues and pull requests are welcome. Start with the
[good first issues](https://github.com/n3vzery/muse-pc-use/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22):
exe signing, multi-monitor scaling checks, capture backends, a Linux
spike and the relay design. Never paste a pairing key into an issue.

## Code signing policy

Releases are unsigned today and SHA-256 verified; SmartScreen
will warn. Supply chain: every GitHub Action is pinned by commit
SHA, the toolchain comes from the runner's own rustup, cargo audit
gates both build and release, the release workflow runs the full
test suite before building, and each release exe carries a build
provenance attestation verifiable with
`gh attestation verify muse-host-agent.exe --repo n3vzery/muse-pc-use`.
Release exes also carry a Windows version resource with product
name and version. A SignPath Foundation application package is prepared
in [docs/signing.md](docs/signing.md) but has not been
submitted; submitting it is the owner's step only, and no
SignPath attribution applies until it is approved. Policy: only binaries built
by this repository's GitHub Actions release workflow from tagged
source are submitted for signing, locally built binaries never
are. Roles: n3vzery is author, reviewer and approver, and
contributions from non-committers need review before merge.

## Donations

If this project helped you, you can support its development:

- Solana: `E61oCnHN6LX6C8sperR9qwTnfV4LNVAikeUDgduo5fTz`
- Ethereum: `0xE842619E0AfF13F6440d6a2813a36273265fd7C8`
- Bitcoin: `bc1qajqs67eut9zjm2s07rpxkp0xqynchmhuu4vprs`
- TON: `UQBj3WVzC-SpWNS1vVeEk8HTo9m_ZpgQ0aVdHB5CQLRtjYLr`
- USDT (TRC20): `TBDtLigEyPxVyRsbPvbS3Wpq33ZQ3ErrcQ`

## License

[MIT](LICENSE)


v1.0.0 notes: stable API v1 and 57 tools, with the known limits
above stated in the release: unsigned exe and unsubmitted
SignPath application, sandbox level 3 as a fail-closed gate,
no phone approve, blind relay not covering the Muse cloud
connector (issue #5), keys without expiry, cold reboot
recovery unproven. v0.19.0 notes: dashboard redesigned on SL UI Matte (segmented mode track, glide switches, status badges, soft-press copy), embedded vanilla CSS and JS with no external assets and Lucide inline icons, every dashboard function kept, fresh dashboard screenshot in README and on the site, dashboard responses now carry a strict CSP plus nosniff, no-referrer, frame deny and no-store headers. No API or tool changes. v0.18.1 notes: verifier P2 fixes. Guide and Pause are rechecked after the approval card wait and before hooks, guide-on stops a running batch, readiness.json refreshes on mode, kill and persistent-Turbo changes, Pause and guide mode persist across restarts, dry_run null and inner-batch non-booleans are bad_request, the SBOM keeps a unique SPDXID per package occurrence in the lock file with downloadLocation from that occurrence's lock source and a version check against the lock root. Doctor output is wider than readiness.json (local paths, boot id, autostart command) and checking the stop flag clears a stale one: no key material, but redact paths before pasting publicly. v0.18 notes: not another agent app, no own LLM or voice loop; safety-gate ideas from [freefall](https://github.com/walidboulanouar/freefall) by walidboulanouar (MIT) ported clean, ported vs rejected in docs/FREEFALL-PORT.md. Dry run and guide mode execute nothing; Pause refuses GUI input and batch; double-Esc in the dashboard is the kill switch. Readiness problems with plain fixes live in readiness.json and health; --doctor --json carries the subset visible without the running agent. Planner grammar: docs/COMMAND-GRAMMAR.md. Benchmark method, no invented numbers: docs/BENCHMARKS.md. Releases include an SPDX SBOM hashed in SHA256SUMS.txt. v0.17 notes: API v1 promise in docs/API.md. Sandbox level3 is a gate, not provisioned, see docs/SANDBOX-LEVEL3.md. Owner PIN is a local dashboard factor only, see docs/PHONE-APPROVE.md.
