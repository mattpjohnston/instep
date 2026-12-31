# Design

Instep is a diagnostic and configuration instrument. A first glance should answer what disagrees, where the evidence came from, and what single step fixes it.

## Evidence grades

Every resource status carries one explicit grade:

| Grade | Terminal label | Meaning |
| --- | --- | --- |
| `Reported` | `reported` | Confirmed by the client's own read-only CLI or resource loader (M2). |
| `OnDisk` | `on-disk` | Expected file or symlink exists at the client's documented path; runtime loading not independently probed. |
| `Missing` | `missing` | Absent from the client's discovery paths while present in the shared set. |
| `Unverified` | `unverified` | Cannot be inspected locally (cloud-managed MCP, `app_managed`, `probe_not_run`, or read/parse error). Never counted as `0`. |

## CLI output rules

- **Streams.** Primary output goes to `stdout`. Warnings and actionable errors go to `stderr`.
- **Machine parity.** Every inspection, planning, locking, review, and import command supports `--json`, emitting a single valid JSON object to `stdout` with no ANSI escapes and the exact same facts shown in human output.
- **Calm formatting.** Right-align numeric measurements with their units (`~12,600 tok`). Mark estimates with `~`. Pair every exception tag (`MISSING`, `LEAK`, `CEILING`, `DUP-MCP`, `GAP`) with a plain text explanation so `NO_COLOR=1` and piped output stay legible. Escape control and hidden Unicode characters when printing untrusted filenames or paths.
- **No decorative chrome.** No ASCII banners, spinning progress bars in non-TTY shells, or promotional upsells in errors or summaries.
- **Explicit timestamps and coverage.** Every receipt and host comparison prints its UTC `captured_at` timestamp, host ID, and uncovered `gaps`. Cached peer comparisons in M2 will flag `STALE` with the capture age.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean verdict, converged `plan`, or successful `receipt`/`schema`/`apply`/`rollback`/`lock`/`init --import` |
| `1` | Actionable findings, missing resource, unexpected cross-host drift, or non-empty `plan` |
| `2` | Usage error, invalid input, unsupported schema, policy or taint violation, overwrite refusal, or unapproved `update --review` findings |
| `3` | Undetermined verdict caused by a missing input/client or unverified coverage gaps |
| `4` | Concurrency or recovery state, such as a concurrent `~/.claude.json` modification, post-apply edit on `rollback`, superseded transaction, or unfinished WAL transaction requiring `apply --resume` or `rollback <txid>` |

Export commands (`receipt`, `schema`) exit `0` when export succeeds even if the captured receipt records findings or coverage gaps so shell pipelines do not abort before `diff`.

## Failure and recovery semantics

- **Read-only commands never mutate.** `scan`, `why`, `budget`, `diff`, `explain`, `plan`, and stdout `receipt`/`schema` perform zero filesystem writes. `init --import` writes only `profile.toml` and `local.toml` in `--out-dir` and refuses to overwrite existing files without `--force`.
- **Non-TTY safety.** `update --review` never hangs waiting on `stdin` when `MEDIUM` or higher findings fire. It prints the structured report and exits `2` until the user passes `--approve`.
- **Atomic WAL and verified rollback.** `apply` persists a secret-free WAL journal before swapping files or symlinks via temp-file plus `rename`. An interrupted apply leaves native JSON and TOML configs parseable and instructs the user to run `instep apply --resume` or `instep rollback <txid>`. Rollback refuses out-of-order reverts and refuses to overwrite post-apply user edits.

## Future dashboard direction (M2 and M3)

When the local dashboard (`instep dashboard`, M2) and optional hosted fleet dashboard (M3) ship:
- Use restrained sans typography for controls and self-hosted Paper Mono (bundled with its licence) for readings, digests, paths, and commands.
- Lead with one fleet table (`Machine · Last verified · Drift · Startup context`) opening inline evidence beside the selected host without losing focus or selection on refresh.
- Keep healthy devices quiet, label offline machines stale without fabricating history points, and display remote toggles as `Proposed` until a paired device returns a signed receipt.

## Unacceptable friction

- Treating an `on-disk` symlink as `reported` loaded state.
- Folding an `unverified` cloud or unprobed MCP server into `0` tokens.
- Overwriting a hand-edited key, comment, model pin, or client-owned directory (`~/.claude/skills/synced/`).
- Blocking a script or CI job on an interactive prompt or requiring a network call during offline verification.
