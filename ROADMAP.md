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
- [ ] First test on a real Windows PC: install, pairing, screenshot and
      click accuracy at 125 and 150 percent scaling

Exit criterion: the agent installs with one command and answers health,
file and screenshot calls on a real PC.

## v0.2.0 Connection (Cloudflare Quick Tunnel)

Decision 2026-12-15: Cloudflare now, own relay later. No accounts for
the user, one-command install stays one command.

- [x] Agent runs cloudflared itself: pinned official release 2026.12.0,
      SHA-256 verified before execution, stored next to the agent
- [x] Quick tunnel exposes only the /v1/ API. Requests with a non-local
      Host or Cloudflare headers get 404 outside /v1/, so the dashboard
      stays localhost-only. Proven by local test
- [x] Dashboard shows tunnel status and URL with copy buttons, tunnel
      toggle, on by default, restart with backoff, killed with the agent
- [x] Pairing walkthrough in the README and docs/CONNECT.md, connector
      helper prepared on the Muse side
- [ ] End-to-end test from the Muse cloud VM to the PC

Exit criterion: Muse in the cloud reads a file and takes a screenshot on
the PC through the tunnel, with Approve mode asking first.

Known Quick Tunnel limits: the URL changes on every tunnel restart, so
the connector host must be re-registered after a restart, and there is
no uptime guarantee. That is accepted for now.

## Later transport: own relay

- [ ] Own relay server: agent holds an outbound WebSocket to the relay,
      Muse calls the relay over HTTPS, stable address, no third-party
      tunnel account
- [ ] Payload encryption between Muse and the agent so the relay is a
      blind pipe: AES-256-GCM on the pairing key, hybrid X25519MLKEM768
      (ML-KEM, FIPS 203) at pairing time
- [ ] Tailscale Serve as an optional transport for users who prefer
      their own tailnet over a public tunnel or relay

Crypto agility: algorithm choices are named in one place, the `crypto`
block of config.json (key_hash_alg, payload_alg, kex_alg), so the next
migration is a config change. pqc-anything scan 2026-12-15: no
quantum-vulnerable crypto in the agent, only false positives from the
deny-list filenames id_rsa and id_ed25519.

## v0.3.0 GUI reliability

- [ ] UI Automation tree with click by element id
- [ ] DXGI Desktop Duplication capture instead of GDI BitBlt
- [ ] Multi-monitor and DPI verification at 100, 125 and 150 percent
- [ ] Batch action sequences in one request
- [ ] Clipboard read and write

Exit criterion: clicks land on the intended element on a two-monitor PC
at mixed scaling, verified on real hardware.

## v0.4.0 Harness depth

- [ ] Patch-style edit_file with diff preview in Approve mode
- [ ] Content grep inside the allowlist
- [ ] Long-running commands with streaming output and cancel
- [ ] Process list and kill
- [ ] File change watching

Exit criterion: Muse can do a full edit, build and test loop on the PC
without the user touching the keyboard.

## v0.5.0 Polish

- [ ] Tray icon with mode indicator
- [ ] Autostart toggle
- [ ] Self-update from GitHub releases with hash verification
- [ ] Code signing
- [ ] Dashboard design pass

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
