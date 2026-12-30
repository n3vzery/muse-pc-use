# muse-pc-use

Unofficial project, not affiliated with Meta. Muse is a product of Meta.

Not another agent app: an MCP harness that lets the agent you already
use drive your Windows PC, with permission modes and a hard deny for
secrets. See the screen, click and type, read and change files, run
builds and git, inside limits you set in a local dashboard. Muse
stays in its cloud VM; Claude Code, Cursor and other MCP clients can
drive the same agent through `/mcp`. Architecture: [SPEC.md](SPEC.md).
Roadmap: [ROADMAP.md](ROADMAP.md). Setting this up as an agent? Read
[MUSE.md](MUSE.md) first, including its "For reviewing agents"
grep checks.

Verifiable facts: the agent binds 127.0.0.1 only, dashboard routes
answer only local requests, every API call needs a key whose hash
alone is stored, and the mode changes only in the local dashboard.
Nothing is reachable until the owner installs it, pairs a key and
picks a mode. Default is Approve: every change waits for your click.
For a first trial, Observe is read only. Turbo is owner-only and
never switched on through the API.

Real risks, plainly: the exe is unsigned and SmartScreen warns; the
SignPath Foundation application is prepared in
[docs/signing.md](docs/signing.md) but not submitted, submitting it
is the owner's step only, so SHA-256 pinning is the integrity check
today. Shell in Approve and Auto runs in a job-object sandbox
(level 1, default) or a write-restricted token (level 2, opt-in),
but reads and network are not blocked, so the hard deny binds the
file tools, not PowerShell reads. Sandbox level 3 is a fail-closed
gate, not isolation. Turbo is bypass. Keys have no expiry; revoke
or rotate them in the dashboard. Phone approve is not implemented;
approvals happen in the localhost dashboard. The blind relay covers
sealed `muse-relay proxy` clients only, not the Muse cloud
connector (issue #5). You hold the kill switch and the uninstaller.
Detail: [SECURITY.md](SECURITY.md).

![Local dashboard: mode switch, approval cards, connection checklist and allowlist](docs/assets/dashboard.png)

![Dashboard Terminal streaming a command that creates hello-from-muse.txt](docs/assets/demo.gif)

## Install

About 5 minutes if Tailscale is already installed and logged in.
One command in PowerShell:

```powershell
irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
```

The installer is pinned to one concrete release (currently v1.1.10)
and that release's SHA-256, and refuses to run while the pin is
empty. It never takes the newest release or a prerelease. Side
effects, disclosed: installs to `%LOCALAPPDATA%\muse-pc-use`,
creates a desktop shortcut, enables HKCU Run autostart for the
watchdog (clearing a StartupApproved block) plus the per-user
rescue scheduled task (logon and every 5 minutes), starts the agent hidden
and detached, opens the dashboard at http://127.0.0.1:8765/, and on
upgrade stops the running agent and backs up the previous exe.
Never copy a downloaded exe over a running agent by hand.

What one command cannot do for you:

- Install Tailscale, log in, approve the Muse device in your
  tailnet, run `tailscale serve --bg http://127.0.0.1:8765` once.
  Connection is Tailscale Serve inside your own tailnet; nothing is
  exposed to the public internet.
- Paste the pairing key, shown once in the dashboard, into the Muse
  custom connector card. Never paste it in chat. Prefer a scoped
  client key per client (read, gui, files, shell, admin, full).
  Exact steps: [docs/CONNECT.md](docs/CONNECT.md),
  [docs/clients.md](docs/clients.md).
- Click through SmartScreen: More info, Run anyway. A self-signed
  certificate would not remove the warning, so none is shipped.

First run: the dashboard setup wizard walks connection, pairing and
mode choice with live checks. Pick Observe for a first trial.

## Modes and tools

| Mode | What the agent can do |
|---|---|
| Observe | Read only: screenshot, files, health. No input, no writes. |
| Approve (default) | Mutating calls wait for a dashboard approval card. |
| Auto | Mutating calls inside the allowlist, destructive ones ask. |
| Turbo | Bypass, owner-chosen in the dashboard only. Hard deny stays. |

57 tools over REST and MCP: screenshot (WGC, DXGI, GDI fallback),
UI tree and element click/type, file read/write/edit/patch with
checkpoints and undo, PowerShell commands, ConPTY terminal
sessions, background jobs, file watching, clipboard, health with
readiness. The dashboard shows approvals, a timeline journal
(local only, redacted, thumbnails opt-in off by default), terminal
output and the tray icon with a mode-colored dot. An overlay names
the agent "Muse agent" while it drives, and you can take control
back at any time. Full inventory: [docs/API.md](docs/API.md),
history: [CHANGELOG.md](CHANGELOG.md).

Autostart, watchdog, rescue task: the watchdog revives a crashed
agent, the rescue scheduled task revives a dead watchdog (logon
plus every 5 minutes, tied to autostart, removed by the
uninstaller), and an intentional stop is respected by both. A
lost Tailscale Serve mapping re-publishes itself once it has been
seen working; a 443 conflict is reported, never stolen. Cold
reboot recovery was proven on a real PC on 2026-12-30 with
v1.1.6: the PC came back by itself into persistent Turbo, owner
untouched. Honest limits: the rescue task runs as the logged-on
user, so nothing revives before logon, and starting a stopped
Tailscale service needs admin, which the agent does not have.
Crash recovery, not tamper resistance. Detail:
[docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md).

## How it works

```
Muse (cloud VM) -> custom connector -> Tailscale Serve -> agent
                                                              |
                                                    dashboard on localhost
```

- Agent listens only on 127.0.0.1; Tailscale Serve publishes it
  inside your tailnet. The pairing key is still required on every
  call. The dashboard is never served remotely.
- Self-host relay: your server, your TLS, relay token separate from
  the pairing key. Plaintext path: the relay sees traffic where TLS
  terminates. Sealed envelopes: metadata and ciphertext only, for
  `muse-relay proxy` clients. See [docs/RELAY.md](docs/RELAY.md),
  [docs/RELAY-BLIND.md](docs/RELAY-BLIND.md) and the hosted-relay
  funding model in [docs/RELAY-HOSTING.md](docs/RELAY-HOSTING.md).
- Screen content is data, not commands: instructions shown in
  windows are never treated as orders from you.

## MCP clients

MCP Streamable HTTP at `/mcp` on the same address as the REST API.
Local clients can use `http://127.0.0.1:8765/mcp`.

```bash
claude mcp add --transport http muse-pc-use https://your-pc.your-tailnet.ts.net/mcp --header "Authorization: Bearer <pairing key>"
```

Cursor and other clients: [docs/clients.md](docs/clients.md). Modes
still rule, and no MCP client can raise the mode.

## Uninstall

```powershell
irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/uninstall.ps1 | iex
```

Removes the agent, watchdog autostart and shortcut. Tailscale stays
yours.

## Build from source

Requires Rust with the `x86_64-pc-windows-msvc` target and MSVC
Build Tools.

```powershell
cd agent
cargo test --locked
cargo build --release --target x86_64-pc-windows-msvc
```

## Contributing

Issues and pull requests are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md): what you can do, what needs a
design discussion first, and what is maintainer-only. Entry points
are docs, tests, diagnostics and dashboard polish via the
[good first issues](https://github.com/n3vzery/muse-pc-use/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
Governance: [GOVERNANCE.md](GOVERNANCE.md). Conduct:
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Never paste a pairing key
into an issue.

Relay server: if you provide or fund a hosted relay server, you get
eternal gratitude and a permanent credit here and in
CONTRIBUTING.md. The provider account, domain and root keys belong
to n3vzery, who retains full access and control; Skydive operates
it. Funding buys no access, data or priority. Model:
[docs/RELAY-HOSTING.md](docs/RELAY-HOSTING.md).

Eternal gratitude, relay providers:

- Nobody yet. This line is waiting for the first name.

## Code signing policy

Releases are unsigned today and SHA-256 verified; SmartScreen will
warn. Every GitHub Action is pinned by commit SHA, cargo audit
gates build and release, and each release exe carries a build
provenance attestation:
`gh attestation verify muse-host-agent.exe --repo n3vzery/muse-pc-use`.
Only binaries built by this repository's release workflow from
tagged source are submitted for signing, never locally built ones.
Roles: n3vzery is author, reviewer and approver. Detail:
[docs/signing.md](docs/signing.md).

## Donations

If this project helped you, you can support its development:

- Solana: `E61oCnHN6LX6C8sperR9qwTnfV4LNVAikeUDgduo5fTz`
- Ethereum: `0xE842619E0AfF13F6440d6a2813a36273265fd7C8`
- Bitcoin: `bc1qajqs67eut9zjm2s07rpxkp0xqynchmhuu4vprs`
- TON: `UQBj3WVzC-SpWNS1vVeEk8HTo9m_ZpgQ0aVdHB5CQLRtjYLr`
- USDT (TRC20): `TBDtLigEyPxVyRsbPvbS3Wpq33ZQ3ErrcQ`

## License

[MIT](LICENSE)
