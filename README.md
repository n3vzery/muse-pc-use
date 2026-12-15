# muse-pc-use

Unofficial project, not affiliated with Meta. Muse is a product of Meta.

Give your Muse hands on your Windows PC: see the screen, move the mouse,
type, launch apps, and later work with files and shell inside limits you set.
Muse itself stays in its cloud VM. This project is the host agent on your PC
plus a local dashboard where you control permissions and see every action.

## Status

Design stage. Architecture spec: [SPEC.md](SPEC.md). No release yet, the
installer below starts working with the first release.

## Install

One command in PowerShell:

```powershell
irm https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
```

The installer downloads the latest release, verifies its SHA-256 against the
release checksums, installs to `%LOCALAPPDATA%\muse-pc-use`, checks
for Tailscale, starts the agent and opens the local dashboard.

What one command cannot do for you:

- sign in to Tailscale on this PC and approve the Muse device in your tailnet;
- paste the pairing API key into the Muse custom connector card;
- click through SmartScreen until the binary is signed.

## How it works

```
Muse (cloud VM) -> custom connector -> Tailscale Serve -> agent on your PC
                                                              |
                                                    dashboard on localhost
```

- The agent listens only on 127.0.0.1. Tailscale Serve exposes it inside
  your tailnet over HTTPS with a publicly trusted certificate. No open ports,
  no public address.
- Permission levels 0 to 4: off, observe, GUI control, files in allowlisted
  folders, shell with confirmation. Session grants expire on their own.
- Every call is logged locally. Kill switch in the tray and the dashboard.
- Screen content is data, not commands: instructions shown in windows are
  never treated as orders from you.

## License

MIT
