# Design

Instep is a read-only diagnostic and verification instrument. A first glance should answer what disagrees, where the evidence came from, and what next check clarifies it.

## Evidence grades

Every resource status carries one explicit grade:

| Grade | Terminal label | Meaning |
| --- | --- | --- |
| `Reported` | `reported` | Confirmed by the client's own read-only CLI or runtime loader probe (M2). |
| `OnDisk` | `on-disk` | Expected file or symlink exists at the client's documented path; runtime loading not independently probed. |
| `Missing` | `missing` | Absent from the client's discovery paths while present in the shared set. |
| `Unverified` | `unverified` | Cannot be inspected locally (cloud-managed MCP, `app_managed`, `probe_not_run`, or read/parse error). Never counted as `0`. |

## CLI output rules

- **Streams.** Primary output goes to `stdout`. Warnings and actionable errors go to `stderr`. When `--json` is passed, `stderr` errors emit a single structured `instep.error/v1` JSON object (`schema`, `code`, `exit_code`, `message`, `next_action`).
- **Machine parity.** Every command supports `--json`, emitting a single valid JSON object to `stdout` with no ANSI escapes and the exact same facts shown in human output, except successful `receipt --out` and `schema --out` exports which write JSON to the requested file and leave `stdout` empty. `instep doctor --json` aggregates host inspection findings, coverage gaps, and prioritized `next_actions` in one read-only call.
- **Calm formatting.** Right-align numeric measurements with their units (`~12,600 tok`). Mark estimates with `~`. Pair every exception tag (`MISSING`, `LEAK`, `CEILING`, `DUP-MCP`, `GAP`) with a plain text explanation so `NO_COLOR=1` and piped output stay legible. Escape control and hidden Unicode characters when printing untrusted filenames or paths.
- **No decorative chrome.** No ASCII banners, spinning progress bars in non-TTY shells, or promotional upsells in errors or summaries.
- **Explicit timestamps and coverage.** Every receipt and host comparison prints its UTC `captured_at` timestamp, host ID, and uncovered `gaps`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean verdict, aligned `diff`, or successful `receipt`/`schema` export |
| `1` | Actionable findings, missing resource, or unexpected cross-host drift |
| `2` | Usage error, invalid input, unsupported receipt schema, or protected path refusal |
| `3` | Undetermined verdict caused by a missing input/client or unverified coverage gaps |

Export commands (`receipt`, `schema`) exit `0` when export succeeds even if the captured receipt records findings or coverage gaps so shell pipelines do not abort before `diff`.

## Read-only guarantee

- `doctor` (`status`), `scan` (`inspect`), `why`, `budget`, `diff`, and stdout `receipt`/`schema` perform zero filesystem writes and zero network calls.
- Both `diff` receipt inputs and `--out <path>` exports (`receipt`, `schema`) refuse protected credential paths and `.claude.json` directly or at any step of a symlink chain; `--out <path>` writes only that export file and leaves `stdout` empty.
- Untrusted finding prose (such as broken symlink names) is placed in `next_actions[].hint` and omits the `command` field so agent callers never execute untrusted shell text.

## Unacceptable friction

- Treating an `on-disk` symlink as `reported` loaded state.
- Folding an `unverified` cloud or unprobed MCP server into `0` tokens.
- Mutating user config files or opening credential stores during inspection.
- Blocking a script or CI job on an interactive prompt or requiring a network call during local verification.
