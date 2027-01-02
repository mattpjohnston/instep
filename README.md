# Instep

Read-only effective-config verifier for coding-agent setups across ten harnesses and multiple machines, without touching credentials, model pins, trust approvals, or live config files.

Instep is a single-binary Rust CLI built for both agent callers and humans. It inspects instructions, skills, cross-client rule and skill leaks, secret-free MCP declarations, and Turn-0 context weight across Claude Code, Codex, Antigravity, Pi, OpenCode, Copilot CLI, Grok Build, Cursor, Amp CLI, and T3 Code.

## Read-only verification

Every command is strictly read-only (`scan`/`inspect`, `doctor`/`status`, `why`, `budget`, `diff`, and stdout `receipt`/`schema`) with zero filesystem writes and zero network calls. Both `diff` receipt inputs and `--out <path>` exports (`receipt`, `schema`) refuse protected credential stores and `.claude.json` at every step of any symlink chain; `--out <path>` writes only the requested export file and leaves stdout empty.

```sh
instep doctor --json
instep scan --json
instep why sql-guide --harness claude
instep budget --json
instep receipt --redact peer --out receipt-mac.json
instep diff receipt-mac.json receipt-linux.json --json
```

Passing `--json` formats stdout as a single JSON object (except successful `receipt --out` and `schema --out` exports, which write JSON to the target file and leave stdout empty) and formats `stderr` failures as structured `instep.error/v1` JSON with stable error codes and recovery guidance.

Every inspection check carries an explicit evidence grade (`reported` when backed by native runtime probes, `on-disk` for filesystem observation, `missing`, or `unverified` with an explicit `gap_reason`). A file on disk is never reported as proof that an agent loaded it.

Instep never opens, copies, hashes, or logs credential stores (`auth.json`, `.credentials.json`, `mcp-auth.json`, `secrets.json`, `antigravity-oauth-token`, `.env*`, SSH/TLS keys, or `~/.claude.json` account state).

## Scope and boundaries

Instep does **not** install skills, write manifests, or mutate harness configs. Authoring, installation, and syncing belong to dedicated upstream tools (such as `chezmoi`, `agnix`, `skills`, `Skillshare`, and `APM`). Instep focuses exclusively on verifying what each harness sees and comparing effective configuration across machines, with effortless `pair-transport` peer diffing next.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean verdict, aligned cross-host comparison, or successful `receipt`/`schema` export |
| `1` | Actionable findings, missing resource, or unexpected cross-host drift |
| `2` | Usage error, invalid input, unsupported receipt schema, or protected path refusal |
| `3` | Undetermined verdict caused by a missing input/client or unverified coverage gaps |

Export commands (`receipt`, `schema`) return `0` on successful output even when the captured host has findings or gaps so capture pipelines can hand receipts to `diff`.

The canonical `instep.receipt/v1` JSON Schema lives under [schemas/instep.receipt.v1.json](schemas/instep.receipt.v1.json).

## Build and verify

```sh
./scripts/check
```

## Documentation

- [docs/PRODUCT.md](docs/PRODUCT.md), promise, scope, non-goals, and adjacent tools
- [docs/DESIGN.md](docs/DESIGN.md), evidence grades, output rules, and exit codes
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), crate boundaries, discovery, and receipt comparison
- [docs/SECURITY.md](docs/SECURITY.md), threat model, secret isolation, and honest limits
- [docs/ROADMAP.md](docs/ROADMAP.md), shipped read-only core, native runtime probes, and `pair-transport` peer diff
- [docs/AGENT-SUPPORT.md](docs/AGENT-SUPPORT.md), tested client versions, paths, and known gaps

## Licence

MIT. See [LICENSE](LICENSE).
