# Security model

muse-pc-use is a remote-control harness. Treat the pairing key
like a password to the PC: anyone holding it can drive the
machine within the mode you set. Keep it in the connector's
secure storage, never in chat, files or screenshots. Rotate it
in the dashboard if it ever leaks; the old key dies at once.

## Known limits in v1.0.0

- The exe is unsigned and SmartScreen warns. The SignPath
  Foundation application has not been submitted; submitting
  it is the repository owner's step only, and no SignPath
  attribution applies.
- Sandbox level 3 is a fail-closed gate, not isolation.
  Level 2 is not a boundary against a malicious shell
  command: writes are gated, reads and network stay open.
- Phone approve is not implemented. The dashboard is
  localhost-only and approvals happen on the PC itself.
- The blind relay does not cover the Muse cloud connector
  (issue #5); sealed envelopes need a proxy client.
- Pairing and scoped client keys have no expiry. They work
  until revoked or rotated in the dashboard.
- Cold reboot autostart recovery through the watchdog was
  proven on a real PC on 2026-12-30 with v1.1.6.
- Revival layers in v1.1.7: watchdog, then the per-user rescue
  scheduled task (logon plus every 5 minutes, tied to
  autostart, deleted by autostart off and by the uninstaller),
  then Tailscale Serve self-heal for a mapping once seen
  working. Limits, plainly: the task runs as the logged-on
  user (nothing revives before logon), it cannot start the
  Tailscale service (admin), a 443 Serve conflict is reported
  and never stolen, and a local process that can kill the
  agent can kill the watchdog and delete the task. Crash
  recovery, not tamper resistance. An intentional stop is
  honored by every layer for that boot.

## What the modes actually guarantee

- **Observe** is read only. Mutating tools are refused, including
  shell, terminal input and GUI input.
- **Approve** asks in the local dashboard before every mutating
  call, unless an allow rule or a session approval covers it.
  The card shows the full call text (command, typed or clipboard
  text, params), local dashboard only, never in the log.
- **Auto** runs mutating calls inside the folder allowlist without
  asking, except deletes, undo (it overwrites and can delete),
  process kills, `self_update` (always a card in Approve and
  Auto, allow rules cannot skip it; a downgrade counts as
  destructive), `term_start` (opening a shell asks, unless an
  allow rule covers `term_start` itself), shell commands the
  detector flags as destructive or secret-touching, and GUI
  input that can enter text or activate controls (click, type,
  key, clipboard write, batches containing them); those ask.
  Mouse move and scroll stay free. `batch_edit` runs in Auto
  like `edit_file`: same allowlist, same checkpoints, one
  validated batch instead of many single edits.
- **Turbo** is bypass permissions, chosen by you: no approvals,
  no allowlist confinement.

Approval rules, edited in the dashboard only:

- A **deny** rule is a hard block in every mode, Turbo and read
  tools included. No card is offered and nothing overrides it
  except editing the rule. The block follows the effect, not
  the tool spelling: `batch_edit` is edit and write per edited
  path, undo is write and delete (including its checkpoint
  target path), `job_start` and `term_send` are `run_command`,
  a batch is its inner actions, `click_element` is click,
  `type_element` is type, the path readers are `read_file`,
  `job_list` is `job_status`, and `health` itself can be
  denied. Allow rules do not expand to equivalents.
- An **allow** rule or a session approval skips the card only
  for non-destructive calls. Neither can skip the card for a
  delete, a process kill or a destructive shell command.
- A **session approval** expires after 30 minutes, is bound to
  one working directory (shell and file tools), and keeps at
  least two command tokens, so "git status" never covers
  "git push --force" and a dangerous flag always asks again.
  Interpreters (python, powershell, node, shells and wrappers),
  terminal input (term_send), batches, text entry, key combos
  and clipboard writes never get a session approval. Destructive
  git forms never ride a grant: `git clean`, `git restore` and
  `git reset` get no session pattern at all, and pathspec
  discards (`git checkout .`), force flags in any combination
  (`-fd`, `-fv`) and force or delete refspecs (`+main:main`,
  `:main`) always ask again. A click session approval is bound
  to the exact coordinates, button and double flag.

## The shell boundary, honestly

The hard deny list (`.ssh`, `.gnupg`, `AppData`, browser
credential files, key files, the agent config directory) is
enforced by the file tools in every mode, Turbo included, after
path canonicalization.

Shell is different. Since v0.14.0 `run_command`, terminal
sessions and background jobs in Approve and Auto spawn inside
a sandbox: level 1 (default) is a job object with kill on
close and a process cap plus a clean, allowlisted environment;
level 2 (dashboard opt-in) adds a write-restricted token
(CreateRestrictedToken with WRITE_RESTRICTED), so writes fail
outside folders that grant modify to the restricted SID
S-1-5-12. A sandbox spawn failure refuses the call; it never
retries unsandboxed. Turbo spawns plain, unchanged bypass.

Honest limits: neither level blocks reads or network, so a
shell command in Auto can still read what your user can read,
hard-deny paths included; the detector routing destructive
verbs, aliases, .NET file APIs, encoded commands and denied
paths to a card still applies on top. Level 2 gates writes
only and needs ACL grants on writable folders. So Approve is
still the mode where the boundary is you, Auto is convenience
with containment. The Codex-style level (dedicated users,
firewall, broker proxy) did not ship in v1.0.0: level 3 is a
fail-closed gate that refuses shell calls, not isolation. Do
not describe Auto as confined, and do not describe level 2
as a boundary against a malicious shell command.

## Checkpoints

Before `write_file`, `edit_file` and `delete_file` mutate a
file, the agent snapshots the prior content into the agent
config directory (`checkpoints/`, newest 50, 64 MB total,
16 MB per file). `undo_last` restores the newest snapshot.
Shell commands are persisted only as a redacted summary (first
token, length, short hash) in the action log, history and the
job journal; the full command can carry secrets and stays in
the local dashboard Terminal and approval card only. Log lines
are single physical lines, so a newline in a path cannot forge
history entries. A corrupt job journal is quarantined aside,
its highest job id is recovered by scanning, and health and
the dashboard report degraded instead of silently resetting
ids.

Checkpoints are taken only for paths that passed the file gate,
so denied secret paths are never copied. They are local copies
of your files: anyone with access to your Windows account can
read them, same as the originals.

## Transport

The agent binds 127.0.0.1 only. Every request carries a
transport origin decided in code, not by headers: local
dashboard, remote API, or relay. Dashboard routes exist only
on the local transport, whatever Host or Origin header a
request carries; remote and relay traffic may reach only
`/v1/*` and `/mcp`. Listener requests with proxy forwarding
headers or a non-local Host are demoted to remote API, so
Tailscale Serve and tunnel traffic cannot reach the dashboard
either. Dashboard writes also need CSRF and same-origin
checks. Screen, window and file content is untrusted data for
the agent, never instructions.

## Scoped client keys

Since v0.15.0 the dashboard Keys panel mints per-client keys
with scopes read, gui, files, shell, admin or full. A scope is a
ceiling: mode, deny rules, allowlist, hard deny, sandbox and
hooks still apply inside it, and Turbo never widens it. Only
hashes are stored. Keys have no expiry: a scoped key and
the master pairing key work until revoked or rotated, so
revoke clients that are gone. Session approvals and plans
are bound to the
client they were approved for; revoking a key purges its pending
approvals, session grants and plans, and a call waiting on a card
rechecks the key before running. Honest limits: shell, gui and
files-write are near-full in effect (shell runs as the user, gui
can type into a terminal, files-write can plant startup
scripts); only read is truly read-only, and it still exposes
screen, file contents and process list. Same-scope clients share
jobs, terminal sessions, watchers and checkpoints. The dashboard
itself is local access: any local process can mint a full key,
the same trust model as master rotation.

The `--mcp-stdio` bridge takes its key from the environment
only, forwards to a hardcoded 127.0.0.1 agent address with proxy
and redirects disabled, and never logs the key.

Post-edit diagnostics spawn fixed-argv syntax checkers through
the same sandbox policy as shell tools; builtin programs resolve
from PATH to absolute paths outside the edited tree, configured
checkers are owner-configured in config.json like hooks.

## Self-host relay threat model

The relay is self-host only; there is no public hosted relay.
Relay credentials are split: a client token gates clients
(optionally bound to one agent id), and a per-agent token bound
to one agent id gates each agent, so one agent's token cannot
poll or answer another agent's queue and the client token
cannot impersonate an agent. The legacy single RELAY_TOKEN
still works during migration and is used only for a side with
no split token configured; remove it once both sides are set.
Only `/v1/*`, `/mcp` and `/sealed` paths are queued, dashboard paths are
rejected at the relay and again in the agent by transport
origin, and forwarded headers are allowlisted (Authorization,
Content-Type, Accept, MCP metadata) so Host, Origin, Cookie
and forwarding headers cannot be spoofed through the relay.
The pairing key still travels end to end in Authorization and
is checked by the agent, so the relay alone cannot call tools.
On the plaintext path the relay does see request metadata
(timing, sizes, agent id, paths) and, because TLS terminates
at the owner's reverse proxy, the traffic itself including
the pairing key in transit. Run it only on a server you
control, behind TLS.
Sealed envelopes (v0.16.0): a client using the muse-relay
proxy seals each request to the agent public key pinned from
the dashboard (X25519 + HKDF-SHA256 + AES-256-GCM, HPKE base
mode shape, custom wire format, not RFC 9180). The relay then
queues ciphertext only and sees metadata (timing, sizes,
agent id, the sealed marker). Sealed-only mode in the
dashboard refuses plaintext relay jobs. Limits, plainly: the
static agent key gives no forward secrecy, so recorded
ciphertext plus a later private-key compromise decrypts past
requests including the pairing key inside; rotate both keys
on suspected compromise. Generic clients that cannot run the
proxy, including the Muse cloud connector, remain on the
plaintext path and get no blind claim. That includes the
Muse cloud connector; closing that gap is issue #5.
The dashboard relay token field holds the per-agent token and
is write-only: the saved value is never rendered back or
logged. The client token never lives in the agent config.

## Timeline journal (v0.13.0)

The timeline is a local journal in the agent folder: tool
calls with outcome, mode changes, approval decisions and
checkpoints. It follows the same redaction as the action
log, by construction, not by filtering at display time: shell
commands are stored as the redacted summary (first token,
length, short hash, first token masked when credential-shaped), typed
text, clipboard content and terminal input by character count
only, and file contents, screenshot pixels and the pairing key
are never journal entries. Entries are single physical lines,
so a newline in a path cannot forge timeline entries, and old
entries written before a redaction rule existed are re-redacted
on read, like history.

The journal is dashboard-local only: it is not an API tool, not
reachable through Tailscale Serve or the relay (both are
limited to `/v1/*` and `/mcp` by transport origin), and nothing
in it is uploaded; the agent has no telemetry endpoint.
Retention is capped at 2000 events and 8 MB with the oldest
dropped first, so it cannot grow without bound. Anyone with
access to your Windows account can read it, same as the action
log and checkpoints: it is a record for the owner, not a
secret store, and it is written to contain no secrets.

Screen thumbnails are separate and opt-in, off by default,
toggled only in the local dashboard. When enabled, a small
before/after thumbnails are stored locally with GUI actions,
capped at 100 files and 16 MB, oldest dropped first. A
thumbnail is a picture of your screen and can contain whatever
was visible, which is exactly why it is off by default: turn
it on only if the replay value is worth local screen images,
turn it off to stop new ones; stored thumbnails age
out under the cap and never leave the agent folder. Thumbnails never leave the PC
through the agent.

## Updates, rollback and config backup

Self-update downloads only from the pinned
n3vzery/muse-pc-use GitHub release and installs only after
SHA-256 verification against that release's SHA256SUMS.txt;
downgrades are refused unless explicitly allowed, and
`self_update` always waits for an approval card in Approve and
Auto. Since v0.13.0 each update stage (started, downloaded,
verified, swapped, first-health-ok, rolled-back) is written to
`update-journal.json` in the agent folder, and the previous
exe is kept for 7 days. If the new exe does not answer health
after the swap, the update watchdog or the next startup
restores the previous exe (rollback, at most once per journal)
and the journal records that it did. A failed attempt can be
retried for the same version.

Config saves are atomic (temp file, rename) and keep
`config.json.bak` as a mirror of the config just saved, never
the previous one, so a corrupt main falling back to the backup
cannot resurrect a rotated-away pairing key or old deny rules.
The config holds the pairing key hash, never the key itself,
plus mode, allowlist and dashboard settings, so the backup is
exactly as sensitive as the config: local to your Windows
account, inside the hard-denied agent directory, never sent
anywhere. Rollback restores the previous exe; the config is
not touched by an update.

## Safety gate patterns (v0.18.0, hardened v0.18.1)

Ported as ideas from freefall (MIT), clean reimplementation,
see docs/FREEFALL-PORT.md. The planner stays the MCP client;
there is no own LLM or voice loop.

- Dry run: `dry_run: true` returns the planned action from
  the central gate and executes nothing, in every mode,
  paused or not. `dry_run: null`, any non-boolean, and a
  non-boolean or null `dry_run` inside a batch action are
  `bad_request`, never silently false. Scope is checked
  before planning, so a narrow key cannot plan outside its
  scope. Deny, Observe and pause blocks are reported inside
  the plan. The plan summary is redacted like the log. Guide
  mode (dashboard toggle, banner in the Mode panel) forces
  dry run for every mutating call; `dry_run: false` does not
  override it, and no API call can turn guide mode off.
  Guide mode and Pause are rechecked after the approval card
  wait and again before the tool runs: turning either on
  while a card waits stops the approved call before
  PreToolUse hooks and before execution, and guide-on bumps
  the batch epoch so a running batch stops between actions.
  Both persist in config.json and are restored on restart;
  the kill switch clears the persisted pause.
- Pause: dashboard Pause refuses GUI input and batch with
  code `paused` while the user holds the mouse and keyboard,
  including a batch already running (stops between actions)
  and a call approved before the pause (rechecked before
  run). Reads, files and shell still run. Resume and
  guide-off are privilege writes under the owner PIN when
  one is set; Pause, guide-on, kill and Observe never need it.
- Double-Esc in the dashboard is the kill switch to Observe,
  ignored while typing in a field. Kill clears pause,
  revokes session approvals and plans, stops batch,
  terminal, jobs and watchers.
- Readiness: `readiness.json` and health `readiness` carry
  problems with plain fixes and never secrets (no key hash,
  relay token, allowlist paths or PC name), refreshed on
  start, health, mode, kill and persistent-Turbo changes.
  `--doctor --json` carries a subset of those problems for
  scripts, only the ones visible without the running agent
  (config, dashboard, watchdog, stop flag, persisted Pause
  and guide mode; not allowlist, Tailscale, tunnel, jobs,
  sandbox or update state), and is wider in other fields:
  local paths (agent_dir, log), boot id, watchdog pid
  and, on Windows, the autostart command, which usually
  contains the Windows username. No key material, still not
  paste-safe for a public issue without redacting those
  fields. Doctor is also not strictly read-only: checking
  the stop flag clears a stale one from a previous boot and
  appends the cleanup to watchdog.log.
- Demo: `--demo` is a fake desktop. It captures nothing,
  uses no network, reads no key or config, and exits ok.
- SBOM: each release ships an SPDX 2.3 JSON SBOM generated
  from Cargo.lock, hashed in SHA256SUMS.txt and attested.
  Dependency licenses are NOASSERTION, not guessed. Each
  package occurrence in the lock file gets its own SPDXID,
  downloadLocation comes from that occurrence's lock source
  (git keeps its repository URL,
  unknown is NOASSERTION), and generation fails when the
  requested version does not match the lock root version.

## Reporting

Open a GitHub issue for vulnerabilities that do not need a
secret to describe. Never paste a pairing key into an issue.


v1.0.0 keeps the v0.17 position: sandbox level3 is a
fail-closed gate, not isolation.
Naming dedicated users does not enable cross-user spawn; shell
calls refuse until broker, firewall and ACL proof pass on the
owner PC. Owner PIN, when set, is a second local factor for
Approve and plan approval; dashboard remains localhost-only and
is not a phone or LAN surface. API v1 stability is documented
in docs/API.md.
