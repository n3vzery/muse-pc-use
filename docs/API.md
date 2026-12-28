# Stable API v1

Since v0.17.0 the REST and MCP tool surface is API version 1.
Health reports `api_version: 1` and `api_stability: "stable-v1"`.

Promise: within API v1, existing tool names, required parameters,
mode names, error codes and health fields are not removed or
renamed. New tools, optional parameters and new health fields may
be added. A breaking change needs API v2 and a migration note here.

Endpoints: `GET /v1/health`, `POST /v1/tools/<name>`, MCP at
`/mcp`, stdio bridge `--mcp-stdio`. Dashboard routes are local UI,
not API, and may change. Relay envelope internals are versioned
separately in docs/RELAY-BLIND.md.

Health performance: `performance.budget_ms` names local targets
(health 250 ms, read tool 1000 ms, screenshot 2000 ms) and
`performance.observed_tool_ms` reports samples, p50, p95 and max
for tool calls since start, excluding health polling. Network
transport is outside the local budget; observed samples include
approval wait and tool work, so read them as end-to-end local
latency, not pure execution.

Deprecation: a v1 field or tool marked deprecated stays for at
least two minor releases with the replacement named here.
Deprecated in v0.17.0: `baseline_hash` on wait_for_visual_change,
replacement `if_hash`; the alias stays through at least v0.19.

Tightened in v0.18.1, still API v1: `dry_run: null` and a
non-boolean or null `dry_run` inside a batch action are
`bad_request` (null parsed as false in v0.18.0). Omit the
field or send a boolean. Guide mode and Pause are rechecked
after the approval card wait, and both persist across agent
restarts; health fields are unchanged.

Additive in v0.18.0, still API v1: optional `dry_run` boolean
on every tool except health (planned action returned, nothing
executed; non-boolean is `bad_request`), health fields
`paused`, `guide_mode`, `dry_run` and `readiness`
(`ready`, `problems[]` with plain fixes, `file`), and error
code `paused` (409) for GUI input and batch while the user
paused GUI input in the dashboard. Planner grammar and safety
gate patterns: docs/COMMAND-GRAMMAR.md.
