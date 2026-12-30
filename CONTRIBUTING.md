# Contributing to muse-pc-use

Unofficial project, not affiliated with Meta. This is a harness that
lets an agent drive a real Windows PC, so safety review is part of
every change, not a final polish step. Read [SECURITY.md](SECURITY.md)
and the [Code of Conduct](CODE_OF_CONDUCT.md) first.

## Start here

- Pick a [good first issue](https://github.com/n3vzery/muse-pc-use/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
  or a `help wanted` issue and comment to claim it, so two people do
  not build the same thing.
- Real entry points: docs and typo fixes, tests for existing
  behavior, diagnostics and error-message improvements, dashboard
  polish, MCP client docs, translations of docs.
- Open an issue before large work. A surprise 2,000-line PR that
  changes a safety boundary will not be merged as-is.
- Never paste a pairing key, scoped key, relay token or unredacted
  log into an issue, PR or chat. Redact paths and hostnames too.

## Dev setup

Windows is the target platform. You need Rust stable with the
`x86_64-pc-windows-msvc` target, MSVC Build Tools with the Windows
SDK, and Python 3 for the SBOM script tests CI runs.

```powershell
cd agent
cargo test --locked
cargo build --release --target x86_64-pc-windows-msvc
```

Run the agent only against a PC that is yours. `--doctor` and
`--demo` exist for local checks without pairing a real client.
Linux can type-check some modules, but Windows CI is the compile
and test proof for Win32 code; say so in the PR when local Windows
verification did not run.

Repo map: `agent/src/` is the Rust agent and relay binaries,
`docs/` holds design and client docs, `site/` is the landing page,
`install.ps1` and `uninstall.ps1` are the installer pair, `mcpb/`
is the MCP bundle manifest.

## What you can do without prior design discussion

- Docs, typo and translation fixes.
- Tests that pin existing behavior, including failing-first
  reproductions of a reported bug.
- Scoped bug fixes with a reproduction and a regression test.
- Dashboard UI polish that keeps the CSP, no external assets and
  Lucide inline icons.
- Diagnostics, health and error-message improvements that leak no
  key material and no file contents.

## Discuss first, in an issue with safety notes

- Any new tool or expanded PC capability.
- Changes to modes, allowlist, approval flow or scoped keys.
- Capture or input backends, multi-monitor behavior.
- Relay or transport changes, API v1 surface changes.
- New dependencies, especially anything that runs at build time.

## What contributors cannot do

These are maintainer-only or rejected outright, however good the
code is:

- Weaken the hard deny, safety gates or dashboard locality, or let
  a client raise its own mode through the API.
- Change auth or key handling without maintainer design sign-off.
- Touch installer hash pins, signing, the release workflow or the
  self-update mechanism. The maintainer cuts releases and pins.
- Add telemetry, phone-home, analytics or an own LLM loop.
- Claim the sandbox, relay or signing isolates more than
  [SECURITY.md](SECURITY.md) states. Honest limits are a feature.
- Test against a PC, account or tailnet that is not yours.

## Pull requests

Fork, branch, keep the PR small and single-purpose. Commit titles:
imperative, capitalized, at most 72 characters, no period. Explain
why in the body. Fill the PR template, including safety impact and
test evidence with CI run ids. Do not bump versions: the Cargo
version, `install.ps1` pin and `mcpb/manifest.json` move together
at release time, by the maintainer.

Review is by the maintainer, n3vzery, with Skydive operating the
project day to day. Small docs and test PRs merge fastest. Safety
boundary changes need a design issue first and may still be
declined; that is the project working as intended, not a judgment
of the contributor.

## Relay server: fund it, get eternal gratitude

A hosted relay needs a real server. If you want to provide one, or
fund one, you get eternal gratitude and a permanent credit in the
README and here. You do not get access: the provider account,
domain, DNS, root keys and tokens belong to n3vzery, who retains
full access and control, and Skydive operates the relay under
n3vzery. A contribution buys no shell, logs, data, priority or
service guarantee. Full model, including the honest blind-relay
limits: [docs/RELAY-HOSTING.md](docs/RELAY-HOSTING.md).

Eternal gratitude, relay providers:

- Nobody yet. This line is waiting for the first name.

## License

Contributions are under the [MIT license](LICENSE). No CLA.
