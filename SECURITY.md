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
  call, unless an allow rule or a session approval pattern covers
  it. Deny rules win over both.
- **Auto** runs mutating calls inside the folder allowlist without
  asking, except deletes, process kills, and shell commands the
  detector flags as destructive or secret-touching; those ask.
- **Turbo** is bypass permissions, chosen by you: no approvals,
  no allowlist confinement.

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
Checkpoints are taken only for paths that passed the file gate,
so denied secret paths are never copied. They are local copies
of your files: anyone with access to your Windows account can
read them, same as the originals.

## Transport

The agent binds 127.0.0.1 only. Remote reach is Tailscale Serve
inside your own tailnet; only `/v1/*` and `/mcp` answer
non-local hosts, the dashboard stays localhost-only with CSRF
and same-origin checks. Screen, window and file content is
untrusted data for the agent, never instructions.

## Self-host relay threat model

The relay is self-host only; there is no public hosted relay.
The relay token gates agent and client to the relay. The
pairing key still travels end to end in Authorization and is
checked by the agent, so the relay alone cannot call tools.
The relay does see request metadata (timing, sizes, agent id,
paths) and, because TLS terminates at the owner's reverse
proxy, the traffic itself including the pairing key in
transit. Run it only on a server you control, behind TLS.
Blind end-to-end encryption is future work and is not claimed.
The dashboard relay token field is write-only: the saved value
is never rendered back or logged.

## Reporting

Open a GitHub issue for vulnerabilities that do not need a
secret to describe. Never paste a pairing key into an issue.
