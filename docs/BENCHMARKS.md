# Benchmarks: method, no invented numbers

This file documents how latency is measured for muse-pc-use.
It deliberately contains no headline numbers: a number without
the machine, transport and sample count behind it is marketing,
and this project does not ship marketing as data. Numbers come
from health on a real PC, or from a recorded run added here
with its conditions.

## What health already reports

`health.performance` carries:

- `budget_ms`: local targets, not measurements. Health
  250 ms, read tool 1000 ms, screenshot 2000 ms. Budgets cover
  local agent work; network transport (Tailscale Serve, relay)
  is outside them.
- `observed_tool_ms`: `samples`, `p50`, `p95`, `max` over the
  last 256 tool calls since agent start, health polling
  excluded. Observed samples include approval wait and the
  tool work itself, so read them as end-to-end local latency,
  not pure execution. With no samples, percentiles are null;
  the agent never claims a budget is met without samples.

## How to record a run

1. Note the conditions: agent version, PC CPU and RAM, mode,
   transport (loopback, Tailscale Serve, relay), capture
   backend from the screenshot answer (`capture_method`:
   `wgc`, `dxgi` or `gdi`), screen size and scale.
2. Warm up with a few calls; first capture and first shell
   spawn pay one-time costs.
3. Measure each tool class separately: `health`, a read tool
   (`list_windows`, `read_file`), `screenshot` (default JPEG
   capped at 1280, then `if_hash` unchanged, then full PNG if
   you care), a GUI action (`click`), `run_command` with a
   trivial command. Approval wait is not latency: use Auto or
   Turbo for timing, or subtract the card wait and say so.
4. At least 30 samples per class. Report p50 and p95, not
   just the mean; one slow capture should not hide.
5. Compare `if_hash` unchanged against a full screenshot:
   unchanged skips encoding and image bytes, which is the
   cheap path a polling planner should live on.
6. Record the run here with date, conditions and the raw
   percentiles, or keep it in your own notes. Do not round a
   p95 down.

## Known costs, qualitatively

- Screenshot cost is capture plus scale plus encode; the
  default cap (JPEG, longest side 1280) exists because a
  full-size PNG of a 4K desktop costs more tokens than the
  information in it. The internal frame buffer answers fresh
  screenshots without a new capture while GUI activity keeps
  it warm.
- Shell cost is dominated by PowerShell startup and the
  command itself; the sandbox spawn (job object, clean
  environment) is small next to that. Persistent terminal
  sessions and background jobs exist to avoid paying startup
  per call.
- The dashboard polls in place (1 s while a command runs,
  3 s otherwise); it is not a streaming endpoint and there is
  deliberately no live-view stream to benchmark.

## Recorded runs

None yet. The first recorded run should name its machine and
transport and follow the method above.
