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

## v0.2.0 Connection

- [ ] Tailscale Serve setup helper in the dashboard
- [ ] Muse custom connector helper and skill
- [ ] End-to-end test from the Muse cloud VM to the PC
- [ ] Pairing walkthrough in the README

Exit criterion: Muse in the cloud reads a file and takes a screenshot on
the PC through the tailnet, with Approve mode asking first.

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
- [ ] Optional public tunnel mode after a separate security audit
- [ ] Full docs
- [ ] Stable API promise

Exit criterion: the API is documented and versioned, and a second client
besides Muse can drive the agent through MCP.

## Later ideas, not promised

- Multiple PCs under one Muse
- Linux and macOS agents
- Optional WebRTC live view in the dashboard
