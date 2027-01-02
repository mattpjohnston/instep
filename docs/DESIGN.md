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

- **Streams.** Primary output goes to `stdout`. Warnings and actionable errors go to `stderr`. When `--json` is passed, `stderr` errors emit a single structured `instep.error/v1` JSON object (`schema`, `code`, `exit_code`, `message`, `next_action`).
- **Machine parity.** Every command supports `--json`, emitting a single valid JSON object to `stdout` with no ANSI escapes and the exact same facts shown in human output. `instep status --json` aggregates host inspection, WAL state, planned drift, adoptable MCP servers, and prioritized `next_actions` in one read-only call.
- **Calm formatting.** Right-align numeric measurements with their units (`~12,600 tok`). Mark estimates with `~`. Pair every exception tag (`MISSING`, `LEAK`, `CEILING`, `DUP-MCP`, `GAP`) with a plain text explanation so `NO_COLOR=1` and piped output stay legible. Escape control and hidden Unicode characters when printing untrusted filenames or paths.
- **No decorative chrome.** No ASCII banners, spinning progress bars in non-TTY shells, or promotional upsells in errors or summaries.
- **Explicit timestamps and coverage.** Every receipt and host comparison prints its UTC `captured_at` timestamp, host ID, and uncovered `gaps`. Cached peer comparisons in M2 will flag `STALE` with the capture age.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean verdict, converged `status`/`plan`/`sync`, or successful `receipt`/`schema`/`apply`/`rollback`/`lock`/`init --import`/`adopt`/`add`/`remove`/`update`/`skill` |
| `1` | Actionable findings, missing resource, unexpected cross-host drift, or pending drift in `status`, `plan`, or `sync --dry-run` |
| `2` | Usage error, invalid input, unsupported schema, policy or taint violation, overwrite refusal, unowned conflict, or unapproved `update` security findings |
| `3` | Undetermined verdict caused by a missing input/client, uncached `--offline` skill, or unverified coverage gaps |
| `4` | Concurrency or recovery state, such as a concurrent `~/.claude.json` modification, post-apply edit on `rollback`, superseded transaction, or unfinished WAL transaction requiring `sync --resume` (`apply --resume`) or `rollback <txid>` |

Export commands (`receipt`, `schema`) exit `0` when export succeeds even if the captured receipt records findings or coverage gaps so shell pipelines do not abort before `diff`.

## Failure and recovery semantics

- **Read-only commands never mutate.** `status`, `scan`, `why`, `budget`, `diff`, `explain`, `plan`, `sync --dry-run`, preview `adopt mcp`, and stdout `receipt`/`schema` perform zero filesystem writes. `init --import` writes only `profile.toml`, `local.toml`, and (when upstream skills are imported) starter `instep.lock` in `--out-dir` and refuses to overwrite existing files without `--force`.
- **Non-TTY safety.** `update` and `add skill` never hang waiting on `stdin` when `MEDIUM` or higher findings fire. They print the structured report and exit `2` until the user passes `--approve`.
- **Atomic WAL and verified rollback.** `sync` and `apply` persist a secret-free WAL journal before swapping files or symlinks via temp-file plus `rename`. An interrupted reconcile leaves native JSON and TOML configs parseable and instructs the caller to run `instep sync --resume` or `instep rollback <txid>`. Manifest mutation commands (`adopt --all`, `add`, `remove`, `update`) also preserve symlinked manifest targets and permissions and roll back touched manifests and lockfiles if a write or pre-WAL reconcile fails. Rollback refuses out-of-order reverts and refuses to overwrite post-apply user edits.

## Future dashboard direction (M2 and M3)

When the local dashboard (`instep dashboard`, M2) and optional hosted fleet dashboard (M3) ship:
- Preserve the user's terminal font and existing CLI behaviour. For future graphical interfaces, bundle self-hosted Geist Sans (with its OFL licence) for controls and UI typography and self-hosted Paper Mono (bundled with its licence) for readings, digests, paths, and commands rather than relying on local font installation or external CDNs.
- Lead with one fleet table (`Machine · Last verified · Drift · Startup context`) opening inline evidence beside the selected host without losing focus or selection on refresh.
- Keep healthy devices quiet, label offline machines stale without fabricating history points, and display remote toggles as `Proposed` until a paired device returns a signed receipt.

## Unacceptable friction

- Treating an `on-disk` symlink as `reported` loaded state.
- Folding an `unverified` cloud or unprobed MCP server into `0` tokens.
- Overwriting a hand-edited key, comment, model pin, or client-owned directory (`~/.claude/skills/synced/`).
- Blocking a script or CI job on an interactive prompt or requiring a network call during offline verification.
