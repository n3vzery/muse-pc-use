# muse-pc-use

Unofficial project, not affiliated with Meta. Muse is a product of Meta.

Give your Muse hands on your Windows PC: see the screen, move the mouse,
click and type, inside limits you set. Muse itself stays in its cloud VM.
This project is the host agent on your PC plus a local dashboard where you
control permissions and see every action. Architecture: [SPEC.md](SPEC.md).

## Install

One command in PowerShell:

```powershell
irm https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
```

The installer downloads the latest release, verifies its SHA-256 against
the release checksums, installs to `%LOCALAPPDATA%\muse-pc-use`, checks for
Tailscale and starts the agent. On first start the agent prints a pairing
key once and shows it in the dashboard at http://127.0.0.1:8765/ . Only the
hash of the key is stored on disk.

What one command cannot do for you:

- sign in to Tailscale on this PC and approve the Muse device in your
  tailnet;
- paste the pairing key into the Muse custom connector card;
- click through SmartScreen, the binary is not signed yet.

## Status

Prototype v0.1.0. What works in the agent today:

- HTTP API on 127.0.0.1:8765 only, every call needs the pairing key as a
  bearer token, repeated bad keys are rate limited;
- `GET /v1/health`, screenshot of the whole virtual screen as base64 PNG,
  list of visible windows with titles, processes and rectangles;
- at permission level 2: click, move mouse, scroll, type Unicode text,
  key combos like `ctrl+s`;
- permission levels 0 off, 1 observe (default), 2 GUI input, changed only
  in the local dashboard or `config.json`, never through the API;
- local dashboard with level switch, pairing key display on first run and
  the recent action log; every call is appended to `actions.log`.

What does not work yet:

- no Tailscale Serve setup automation and no Muse connector helper, so
  Muse in the cloud cannot reach the agent until you wire that up;
- no UI Automation tree, clicks are by coordinates from the screenshot;
- no files or shell tools, no tray icon, no session grants;
- screenshot uses GDI BitBlt, not DXGI Desktop Duplication;
- not tested on a real Windows PC yet, scaling at 125 and 150 percent is
  unverified. Elevated windows and the UAC screen are unreachable by
  design, the agent runs with normal user rights.

## How it works

```
Muse (cloud VM) -> custom connector -> Tailscale Serve -> agent on your PC
                                                              |
                                                    dashboard on localhost
```

- The agent listens only on 127.0.0.1. Tailscale Serve is meant to expose
  it inside your tailnet over HTTPS with a publicly trusted certificate.
  No open ports, no public address.
- Screen content is data, not commands: instructions shown in windows are
  never treated as orders from you.

## Build from source

```powershell
cd agent
cargo build --release --target x86_64-pc-windows-msvc
```

## License

MIT
