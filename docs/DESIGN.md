# Design

Instep is a diagnostic and configuration instrument. A first glance should answer what disagrees, where the evidence came from, and what single step fixes it.

## Evidence grades

Every resource status carries one explicit grade:

| Grade | Terminal label | Meaning |
| --- | --- | --- |
| `Reported` | `reported` | Confirmed by the harness's own read-only CLI or resource loader. |
| `OnDisk` | `on-disk` | Expected file or symlink exists at the harness's documented path; runtime loading not independently probed. |
| `Missing` | `missing` | Absent from the harness's discovery paths while present in the shared/intended set. |
| `Unverified` | `unverified` | Cannot be inspected locally (e.g. cloud-managed MCP, `auth_required`, `pending_approval`, or unavailable probe). Never counted as `0`. |

## CLI output rules

- **Streams:** Primary output goes to `stdout`. Progress, warnings, and actionable errors go to `stderr`.
- **Machine parity:** Every inspection and diff command supports `--json`, emitting a single valid JSON object to `stdout` with no ANSI escapes and the exact same facts shown in human output.
- **Calm formatting:** Right-align numeric measurements with their units (`65,276 B`, `~12,600 tok`). Mark estimates with `~`. Reserve amber/coral strictly for real exceptions (`LEAK`, `RISK`, `FAIL`, `MISSING`, `GAP`) and pair every color cue with a written tag so `NO_COLOR=1` and piped output stay completely legible.
- **No decorative chrome:** No ASCII banners, spinning progress bars in non-TTY shells, or promotional upsells in errors or summaries.
- **Explicit timestamps and coverage:** Every receipt and host comparison prints its UTC `captured_at` timestamp, host ID, and uncovered `gaps`. Cached peer comparisons in M2+ will additionally flag `STALE` with the capture age.

## Exit codes

For diagnostic and verification commands (`scan`, `why`, `budget`, `diff`):

| Code | Meaning |
| --- | --- |
| `0` | Clean — no actionable findings, unexpected drift, or unverified coverage gaps |
| `1` | Actionable findings, missing resource, or unexpected cross-host drift present |
| `2` | Usage error, invalid input, unsupported schema, or fail-closed policy/taint violation (M1+) |
| `3` | Undetermined — missing input/harness or unverified coverage gaps prevent a clean verdict |
| `4` | *(M1+)* Concurrency or recovery state — concurrent native config edit or unfinished journal requiring `--resume` or `rollback` |

Export commands (`receipt`, `schema`) exit `0` when export succeeds—even if the captured receipt records findings or coverage gaps—so shell pipelines do not abort before `diff`. They exit `2` on usage or write failure and `3` if `--home` is missing.

## Failure and recovery semantics

- **Default inspection commands never mutate.** `scan`, `why`, `budget`, `diff`, and stdout `receipt`/`schema` perform zero filesystem writes. Passing `--out <path>` to `receipt` or `schema` creates parent directories if needed and writes only that explicitly requested file.
- **Non-TTY safety:** Interactive review prompts (such as `update --review` in M1) never hang when `stdin` is not a TTY; they emit the structured diff and exit with a non-zero review-required code unless explicitly authorized by flag.
- **Atomic rollback (M1+):** Mutations write a pre-image journal before swapping files or symlinks via temp-file + `rename`. An interrupted apply leaves all native JSON/TOML configs parseable and instructs the user to run `instep apply --resume` or `instep rollback <txid>`.

## Future dashboard direction (M2–M3)

When the local dashboard (`instep dashboard`, M2) and optional hosted fleet dashboard (M3) ship:
- Use restrained sans typography for controls and self-hosted Paper Mono (bundled with its licence) for readings, digests, paths, and commands.
- Lead with one fleet table (`Machine · Last verified · Drift · Startup context`) opening inline evidence beside the selected host without losing focus or selection on refresh.
- Keep healthy devices quiet, label offline machines stale without fabricating history points, and display remote toggles explicitly as `Proposed` until a paired device returns a signed receipt.

## Unacceptable friction

- Treating an `on-disk` symlink as `reported` loaded state.
- Folding an `unverified` cloud or unauthenticated MCP server into `0` tokens.
- Overwriting a hand-edited key, comment, model pin, or client-owned directory (`~/.claude/skills/synced/`).
- Blocking a script or CI job on an interactive prompt or requiring a network call during offline verification.
