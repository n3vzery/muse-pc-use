# Code signing: SignPath Foundation application package

Status: prepared, not submitted as of v1.0.0. Submitting
needs the repository owner's identity and is the owner's
step only, so this file is everything ready to paste, and
the workflow skeleton is disabled until approval. Releases
today are unsigned and SHA-256 verified; SmartScreen will
warn, and no SignPath attribution applies.

## Why SignPath Foundation

Free Authenticode signing for open source projects. The
certificate is issued to SignPath Foundation, the key stays on
their HSM, and every release signing request needs a named human
approver. A self-signed certificate would not remove the
SmartScreen warning, so it is not shipped as theater.

## Eligibility, checked 2026-12-15, packet refreshed 2026-12-28 for v0.17.0

| Requirement | muse-pc-use |
| --- | --- |
| OSI-approved license, no dual licensing | MIT, `LICENSE` in repo root |
| No proprietary components | Rust agent, all dependencies open source, system libraries only |
| Actively maintained, already released in signable form | Full GitHub releases since v0.5.0, exe plus SHA256SUMS |
| Documented functionality on download page | README with screenshot, modes, install, limits |
| Own repository and build scripts, sign only own source | n3vzery/muse-pc-use, GitHub Actions release workflow |
| Automated trusted build | GitHub-hosted windows-latest, artifact uploaded before signing |
| MFA for every team member | Owner to confirm on GitHub and SignPath before applying |
| Named authors, reviewers, approvers | Owner holds all roles today, see policy below |
| Code signing policy on project and download pages | README section, linked from releases after approval |
| Verifiable reputation | Weak point: project is young; releases through v1.0.0, blind relay, scoped keys and timeline are shipped, reputation still the weak point |

Honest risk: this is a remote-control agent by design. SignPath
terms exclude malware, potentially unwanted programs and hacking
tools. The defense is the control model, stated plainly in the
application: local dashboard only, pairing key, Observe/Approve/
Auto/Turbo modes, hard deny on credential paths, kill switch,
nothing public by default, transport inside the user's own
tailnet. If they still class it as a hacking tool, the fallback
is a paid OV certificate, not a workaround.

## Application draft, copy and paste

Apply at https://signpath.org/apply as the repository owner.

- Project name: muse-pc-use
- Repository: https://github.com/n3vzery/muse-pc-use
- Download page: https://github.com/n3vzery/muse-pc-use/releases
- License: MIT
- Description: muse-pc-use is an open source Rust agent that
  gives Muse, Meta's personal AI agent, hands on the user's own
  Windows PC: files, PowerShell, a live terminal, screenshots and
  clicks by UI element. It is built around user control. The
  agent listens on 127.0.0.1 only, is published inside the user's
  own Tailscale tailnet, and every call needs a pairing key.
  Modes: Observe is read only, Approve asks the user before every
  mutating call, Auto stays inside an allowlist, Turbo is an
  explicit opt-in bypass. Sensitive paths (.ssh, AppData, browser
  credentials, key files) are denied in every mode, and a kill
  switch drops to Observe instantly.
- Artifacts to sign: `muse-host-agent.exe` and `muse-relay.exe` (x64), built by the
  release workflow in this repository from tagged source.
- Build system: GitHub Actions, GitHub-hosted runners only.
- Team: n3vzery is author, reviewer and approver. MFA to confirm before applying.
- Code signing policy: in README, section "Code signing policy".

After approval, add the attribution SignPath requires to
README and release notes. Do not add any SignPath
attribution before approval; none applies today.

## After approval, wiring

1. Install the SignPath GitHub App on n3vzery/muse-pc-use.
2. In SignPath: project `muse-pc-use`, signing policy
   `release-signing`, artifact configuration for a zip holding
   `muse-host-agent.exe`, GitHub.com as trusted build system.
3. Create a least-privilege CI user with submitter permission and
   an API token.
4. Repository secret: `SIGNPATH_API_TOKEN`. Repository
   variables: `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`,
   `SIGNPATH_SIGNING_POLICY_SLUG`.
5. Enable `.github/workflows/signing.yml` (remove `if: false`),
   pin the SignPath action to a reviewed commit SHA, and merge
   its steps into the release workflow so the signed exe is what
   gets published and hashed. SHA256SUMS must be computed after
   signing, never before.
6. First signed release: approver approves the request in
   SignPath, then verify the signature and SmartScreen behavior
   on a clean Windows profile before announcing it.

## Code signing policy (also in README)

Only binaries built by this repository's GitHub Actions release
workflow from tagged source are submitted for signing. Locally
built binaries are never signed. Roles: n3vzery is author,
reviewer and approver; contributions from non-committers need
review before merge. Every signing request is approved by the
approver in SignPath before the signed artifact is published.
