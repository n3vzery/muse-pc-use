# Security model

muse-pc-use is a remote-control harness. Treat the pairing key
like a password to the PC: anyone holding it can drive the
machine within the mode you set. Keep it in the connector's
secure storage, never in chat, files or screenshots. Rotate it
in the dashboard if it ever leaks; the old key dies at once.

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

Shell is different. `run_command`, terminal sessions and
background jobs spawn a real PowerShell running as your user
(as administrator if you opted into elevated mode). There is no
OS sandbox around it yet. In Approve mode every command waits
for your card. In Auto mode a token-based detector routes
destructive verbs, aliases, .NET file APIs, encoded commands
and direct references to denied paths to an approval card, but
a determined command can still construct a path the detector
does not recognize. In Turbo nothing asks.

So: Approve is the mode where the boundary is you. Auto is
convenience with a safety net, not a sandbox. Turbo is full
trust in the agent. A Windows sandbox for shell in Approve and
Auto (restricted token plus ACLs, like Codex on Windows) is the
planned structural fix; until it ships, do not describe Auto as
confined.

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

## Self-host relay threat model

The relay is self-host only; there is no public hosted relay.
Relay credentials are split: a client token gates clients
(optionally bound to one agent id), and a per-agent token bound
to one agent id gates each agent, so one agent's token cannot
poll or answer another agent's queue and the client token
cannot impersonate an agent. The legacy single RELAY_TOKEN
still works during migration and is used only for a side with
no split token configured; remove it once both sides are set.
Only `/v1/*` and `/mcp` paths are queued, dashboard paths are
rejected at the relay and again in the agent by transport
origin, and forwarded headers are allowlisted (Authorization,
Content-Type, Accept, MCP metadata) so Host, Origin, Cookie
and forwarding headers cannot be spoofed through the relay.
The pairing key still travels end to end in Authorization and
is checked by the agent, so the relay alone cannot call tools.
The relay does see request metadata (timing, sizes, agent id,
paths) and, because TLS terminates at the owner's reverse
proxy, the traffic itself including the pairing key in
transit. Run it only on a server you control, behind TLS.
Blind end-to-end encryption is future work and is not claimed.
The dashboard relay token field holds the per-agent token and
is write-only: the saved value is never rendered back or
logged. The client token never lives in the agent config.

## Reporting

Open a GitHub issue for vulnerabilities that do not need a
secret to describe. Never paste a pairing key into an issue.
