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

## Later transport: own relay

- [ ] Own relay server: agent holds an outbound WebSocket to the relay,
      Muse calls the relay over HTTPS, stable address, no third-party
      tunnel account
- [ ] Payload encryption between Muse and the agent so the relay is a
      blind pipe: AES-256-GCM on the pairing key, hybrid X25519MLKEM768
      (ML-KEM, FIPS 203) at pairing time
- [x] Tailscale Serve as the working transport today (v0.2.1)

Crypto agility: algorithm choices are named in one place, the `crypto`
block of config.json (key_hash_alg, payload_alg, kex_alg), so the next
migration is a config change. pqc-anything scan 2026-12-15: no
quantum-vulnerable crypto in the agent, only false positives from the
deny-list filenames id_rsa and id_ed25519.

## v0.3.0 Terminal

Pulled forward by the user on 2026-12-15: streamed command output was
planned for v0.4.0, GUI reliability moves to v0.4.0.

- [x] Live Terminal in the dashboard: run_command output streams in
      as it runs, prompt line with cwd, status pill, duration,
      copy-output, auto-scroll that pauses when reading history
- [x] Terminal scrollback is memory only (last 20 commands, 256 KB
      output each), Clear button, never on the API or in the log
- [x] Hard deny answers clean 403 on every path, including a denied
      folder that does not exist (live v0.2.4 returned 500 there)

Exit criterion: the user watches a cargo build stream in the
dashboard Terminal while Muse runs it from the cloud.

## v0.4.0 GUI reliability

- [ ] UI Automation tree with click by element id
- [ ] DXGI Desktop Duplication capture instead of GDI BitBlt
- [ ] Multi-monitor and DPI verification at 100, 125 and 150 percent
- [ ] Batch action sequences in one request
- [ ] Clipboard read and write

Exit criterion: clicks land on the intended element on a two-monitor PC
at mixed scaling, verified on real hardware.

## v0.4.x Harness depth

- [ ] Patch-style edit_file with diff preview in Approve mode
- [ ] Content grep inside the allowlist
- [ ] Long-running commands with cancel (streaming output shipped in
      v0.3.0 Terminal)
- [ ] Process list and kill
- [ ] File change watching

Exit criterion: Muse can do a full edit, build and test loop on the PC
without the user touching the keyboard.

## v0.5.0 Polish

- [ ] Tray icon with mode indicator
- [ ] Autostart toggle
- [ ] Self-update from GitHub releases with hash verification
- [ ] Code signing
- [x] Dashboard design pass (v0.2.1, more polish welcome)

Exit criterion: install and update need no manual steps and no
SmartScreen warning.

## v1.0.0

- [ ] MCP Streamable HTTP adapter for other clients
- [ ] Public tunnel or relay mode hardened after a separate security audit
- [ ] Full docs
- [ ] Stable API promise

Exit criterion: the API is documented and versioned, and a second client
besides Muse can drive the agent through MCP.

## Later ideas, not promised

- Multiple PCs under one Muse
- Linux and macOS agents
- Optional WebRTC live view in the dashboard
