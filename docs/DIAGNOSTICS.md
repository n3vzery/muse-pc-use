# Post-edit diagnostics

`edit_file`, `batch_edit` and `apply_patch` answers carry a
`diagnostics` field when a syntax checker applies to a written
file: status, per-file diagnostics with line and column, counts
and duration. The edit itself never fails or rolls back because
of a checker. Pass `"diagnostics": false` in the call to skip.

This is deliberately not an LSP client. A resident language
server executes project code (build scripts, proc macros,
plugins) and indexes for a long time on weak hardware; one-shot
write-free syntax checkers give the edit-broke-the-file signal in
milliseconds. Type errors and cross-file diagnostics are out of
scope; run your build or type checker through `run_command` or a
job for those.

Builtins, only when the program is found on PATH (absolute path,
never a bare name, WindowsApps stubs excluded, a checker inside
the edited tree is refused):

| Extension | Checker |
|---|---|
| json | in-process JSON parse, exact line and column |
| py | `python -c compile(...)`, no bytecode written |
| js, cjs, mjs | `node --check` |
| go | `gofmt -e` |
| rs | `rustfmt --edition 2021 --emit stdout` (parse only) |

Checkers run argv-only, no shell, through the same sandbox
policy as shell tools (Turbo is bypass, as everywhere). Caps:
10 files per call, 3 seconds total by default, 20 diagnostics
per file. Checker output is never persisted to the log, history
or timeline.

Owner-configured checkers replace the builtin per extension in
`config.json` (dashboard trust level, like hooks; never accepted
from the API):

```json
"diagnostics": {
  "enabled": true,
  "timeout_ms": 3000,
  "checkers": [
    {"extensions": ["rs"], "program": "C:\\tools\\rustfmt.exe",
     "args": ["--edition", "2024", "--emit", "stdout", "{path}"]}
  ]
}
```

`program` must be an absolute path and `args` must contain
`{path}` (`{dir}` is also substituted). A configured checker
whose program is missing reports `unavailable` instead of
silence, so a broken config is visible.
