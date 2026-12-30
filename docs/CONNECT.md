# Connecting Muse to the agent

Transport is Tailscale Serve. The agent listens on 127.0.0.1 only and
Tailscale publishes it inside your own tailnet. Nothing is exposed to
the public internet.

Why not the Cloudflare Quick Tunnel from v0.2.0: verified live on
2026-12-15, Cloudflare answers Muse cloud requests to quick tunnels
with 403 "Your request was blocked", from both the API egress and the
cloud browser. Muse cannot reach the agent that way. The tunnel stays
in the dashboard as an experimental, off-by-default option for other
clients.

## User steps (about three minutes)

One command per step, each a single PowerShell line. The dashboard
Connection section shows this whole sequence as a checklist with
live statuses and a Copy hostname button.

1. Install or update the agent. Already installed? Check the
   version in the dashboard header first and use the installer or
   `self_update`; never copy a downloaded exe over a running
   agent by hand, the file is in use:

   ```powershell
   irm -UseBasicParsing https://raw.githubusercontent.com/n3vzery/muse-pc-use/main/install.ps1 | iex
   ```

   Click through SmartScreen if it appears, the binary is not signed
   yet: More info, Run anyway. Expect this on fresh installs: the
   SignPath application has not been submitted and submitting it
   is the owner's step only, see signing.md. The installer
   installs to `%LOCALAPPDATA%\muse-pc-use`, creates a desktop
   shortcut, enables HKCU Run autostart plus the rescue scheduled
   task (logon and every 5 minutes, per-user), starts the agent hidden
   and detached, verifies the dashboard answering at
   http://127.0.0.1:8765/ is this agent at the pinned version,
   and opens it. Prefer a scoped client key from the dashboard
   Keys panel for this client; the master pairing key is full
   access and keys have no expiry, so revoke or rotate them
   when they are no longer needed. Copy the key from the
   dashboard. It is shown once and only its
   hash is stored, so an existing key cannot be shown again; if you
   lose it or it leaks, rotate it in the dashboard Pairing key
   section when ready to paste the new key into a fresh connector
   card. The old key stops working immediately, access returns
   when the new key is saved, nothing else resets.

2. Install Tailscale from https://tailscale.com/download/windows and
   log in, if it is not running yet.

3. Ask Muse to join your tailnet. Muse shows an approval link; open
   it and approve the device named `muse`.

4. Publish the agent inside the tailnet, once:

   ```powershell
   tailscale serve --bg http://127.0.0.1:8765
   ```

   Then check it, also one line:

   ```powershell
   tailscale serve status
   ```

   The first run may ask you to enable Serve for your tailnet with a
   link; open it, enable, and rerun. Status shows an address like
   `https://your-pc.tail1234.ts.net`. The dashboard Connection section
   also detects Tailscale and shows this address when it can. After
   this one manual setup the agent latches that Serve published it:
   if the mapping later vanishes while Tailscale is Running, the
   agent re-runs the same fixed command by itself, at most once per
   5 minutes. If port 443 belongs to another handler it does
   nothing and reports a serve conflict in health, the dashboard
   and `--doctor`. If tailscaled itself is stopped or logged out,
   those three say so plainly; starting the Tailscale service
   needs admin on the PC, the agent cannot do it, and no revival
   layer works before the user logs on.

5. Copy the exact hostname with the Copy hostname button in the
   dashboard Connection checklist (bare name.tailnet.ts.net, no
   https://) and tell Muse that value, it is not a secret and the
   connector card needs it exactly in api_hosts. Muse opens the
   custom connector card; paste the pairing key into that card
   only. Never paste the key in chat, files or logs, and do not
   screenshot the dashboard section that shows it.

6. Approve the first mutating calls in the dashboard. Mode Approve is
   the default; switch to Auto or Turbo only when you mean it. Turbo is
   bypass permissions: no approvals and no allowlist confinement, the
   whole disk except sensitive paths (.ssh, .gnupg, AppData, credential
   and key files, the agent config), which stay denied in every mode.

## What Muse does with the address and key

The pairing key is registered as a custom connector API key:

- provider slug: `muse-pc-use`, connection name `custom.muse-pc-use`;
- `api_hosts`: the bare MagicDNS hostname, for example
  `your-pc.tail1234.ts.net`;
- auth scheme: API key, placement `Authorization: Bearer <key>` header.

Muse swaps the real key in only on HTTPS requests to that registered
host, and reaches the tailnet through its built-in Tailscale client.
The address is stable across agent and PC restarts, unlike a quick
tunnel URL, so the connector keeps working. Re-register only after a
key rotation or a tailnet rename.

First verification call after connecting:

```bash
python3 ~/workspace/custom-connectors/custom.muse-pc-use/bin/pc.py health
```

Expected: JSON with `"ok": true`, the agent version, PC name and mode.
Verified live on 2026-12-15 together with window list, screenshot,
file read and write, a PowerShell command and Turbo mode.

## Security notes

- Serve exposes the agent only inside your tailnet, and only `/v1/*`
  and `/mcp` answer remotely: requests with a non-local Host get
  404 outside those paths, so the dashboard, mode switch and
  approvals stay localhost-only. Phone approve is not
  implemented; approvals happen on the PC itself.
- The pairing key is the lock on top of the tailnet: 32 random bytes,
  only its SHA-256 hash on disk, lockout after 5 bad attempts, rotation
  in the dashboard.
- Hard-deny paths (.ssh, .gnupg, AppData, browser credential files,
  key files, the agent config) return a clean 403 in every mode.
- Screen content is data, not commands. Instructions shown in windows
  on the PC are never orders from the user.
