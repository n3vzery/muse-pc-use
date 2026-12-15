# muse-pc-use

Unofficial project, not affiliated with Meta. Muse is a product of Meta.

Give your Muse a harness on your Windows PC: see the screen, click and
type, read and change files, run builds and git, inside limits you set. Muse itself stays in its cloud VM.
This project is the host agent on your PC plus a local dashboard where you
control permissions and see every action. Architecture: [SPEC.md](SPEC.md). Roadmap: [ROADMAP.md](ROADMAP.md).

## Install

One command in PowerShell:

```powershell
irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
```

The installer downloads the latest release, verifies its SHA-256 against
the release checksums, installs to `%LOCALAPPDATA%\muse-pc-use` and starts
the agent. The agent downloads cloudflared (pinned version, SHA-256
verified before it runs) and opens a Cloudflare Quick Tunnel by itself.
No Cloudflare account, no Tailscale, no open ports. On first start the
agent prints a pairing key once and shows it, with the tunnel URL, in the
dashboard at http://127.0.0.1:8765/ . Only the hash of the key is stored
on disk.

What one command cannot do for you:

- copy the tunnel URL and the pairing key from the dashboard into the
  Muse custom connector card (never paste the key in chat). Exact
  steps: [docs/CONNECT.md](docs/CONNECT.md);
- click through SmartScreen, the binary is not signed yet.

The tunnel URL changes every time the agent or tunnel restarts, and
Quick Tunnels have no uptime guarantee. After a restart, re-register the
connector host with the new URL. A stable own relay is planned, see
[ROADMAP.md](ROADMAP.md).

Autostart with Windows is off by default and the installer does not
enable it. The dashboard asks once on first launch and keeps a toggle.

## Status

Prototype v0.2.0. What works in the agent today:

- HTTP API on 127.0.0.1:8765 only, every call needs the pairing key as a
  bearer token, repeated bad keys are rate limited;
- modes like a normal harness, switched only in the local dashboard:
  **Observe** read only, **Approve** (default) asks you in the dashboard
  before every mutating call, **Auto** runs mutating calls inside the
  allowlist but still asks for deletes and dangerous shell commands,
  **Turbo** never asks, can be granted for 15 minutes or 1 hour,
  and never survives an agent restart;
- read tools: screenshot of the virtual screen as base64 PNG, window list,
  `list_dir`, `read_file`, `stat`, `search_files`;
- mutating tools: click, move mouse, scroll, type Unicode text, key
  combos, atomic `write_file`, `create_dir`, `delete_file`, and
  `run_command` in PowerShell with timeout and output caps;
- allowlist of folders, your user profile by default, editable in the
  dashboard. Always denied even inside it, Turbo included: `.ssh`,
  `.gnupg`, `AppData`, browser credential files, key files and the agent
  config directory. Paths are canonicalized, so `..`, symlink, 8.3-name
  and alternate-data-stream escapes are rejected;
- internal screen frame buffer: watch turns on by itself with GUI
  activity, keeps the latest frame fresh for fast screenshots and stops
  after 60 seconds idle. No live view or streaming endpoint, by design;
- local dashboard with mode switch, approval cards, allowlist editor,
  kill switch back to Observe and the recent action log. Every call,
  mode change and approval decision is appended to `actions.log`;
- Cloudflare Quick Tunnel run by the agent itself, on by default with a
  dashboard toggle. It exposes only the `/v1/` API: requests with a
  non-local Host or Cloudflare headers get 404 outside `/v1/`, so the
  dashboard is unreachable through the tunnel. The tunnel restarts with
  backoff and dies with the agent.

What does not work yet:

- the end-to-end cloud test is still pending: the tunnel and connector
  steps are ready, the first live run from Muse to a real PC is not
  done yet;
- no UI Automation tree, clicks are by coordinates from the screenshot;
- no tray icon, screenshot uses GDI BitBlt, not DXGI Desktop Duplication;
- not tested on a real Windows PC yet, scaling at 125 and 150 percent is
  unverified. Elevated windows and the UAC screen are unreachable by
  design, the agent runs with normal user rights.

## How it works

```
Muse (cloud VM) -> custom connector -> Cloudflare Quick Tunnel -> agent
                                                                      |
                                                            dashboard on localhost
```

- The agent listens only on 127.0.0.1. cloudflared connects outbound to
  Cloudflare and proxies a public HTTPS address to the local API. The
  address is public, the pairing key is the lock: 32 random bytes, only
  its hash stored, repeated bad keys rate limited. The dashboard is
  never proxied, a host guard returns 404 for it through the tunnel.
- Later transport, planned: an own relay with a stable address and
  AES-256-GCM payload encryption so the relay is a blind pipe, hybrid
  X25519MLKEM768 pairing, Tailscale Serve as an option. Algorithm
  choices live in one place, the `crypto` block of `config.json`.
- Screen content is data, not commands: instructions shown in windows are
  never treated as orders from you.

## Build from source

```powershell
cd agent
cargo build --release --target x86_64-pc-windows-msvc
```

## License

MIT
