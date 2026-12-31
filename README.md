# Instep

Inspect and reconcile coding-agent setups across clients and machines, spot missing skills and cross-client leaks, review supply-chain diffs, and estimate Turn-0 startup weight before you type.

Instep is a single-binary Rust CLI that inspects and reconciles coding-agent setups across ten clients without touching credentials, model pins, or trust approvals.

## Start without config

Instep works against an existing setup with zero config files, zero accounts, and zero network calls. Inspection commands (`scan`, `why`, `budget`, `diff`, `explain`, `plan`, and stdout `receipt`/`schema`) perform zero filesystem writes. Passing `--out <path>` writes only the requested file.

```sh
instep scan
instep why rust-craft --harness claude
instep budget
instep receipt --out receipt-mac.json
instep diff receipt-mac.json receipt-linux.json
```

## Adopt and reconcile

Import an existing `~/.agents` setup read-only into starter `profile.toml` (`L0`) and `local.toml` (`L3`) manifests without modifying any client config:

```sh
instep init --import
instep explain instruction:global
instep plan
instep apply
instep rollback <txid>
```

Pin staged skill trees to deterministic `instep.lock/v1` digests and review upstream changes (`SEC-001` through `SEC-010`) before activation:

```sh
instep lock ./skills/my-skill --name my-skill --source-url https://github.com/org/repo.git --commit <sha> --out instep.lock
instep lock ./skills/my-skill --name my-skill --verify instep.lock
instep update --review ./old-skill ./new-skill
```

Every inspection check carries an explicit evidence grade: **reported** (native client probe, planned for M2), **on-disk** (filesystem discovery only), **missing**, or **unverified** (with a reason). A file on disk is never reported as proof that an agent loaded it.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean verdict, converged plan, or successful export/apply/rollback/import |
| `1` | Actionable findings, missing resource, unexpected cross-host drift, or non-empty `plan` |
| `2` | Usage error, invalid input, policy or taint violation, overwrite refusal, or unapproved `update --review` findings |
| `3` | Undetermined verdict caused by a missing input/client or unverified coverage gaps |
| `4` | Concurrency or recovery state, such as a concurrent `~/.claude.json` write, post-apply edit on rollback, or unfinished WAL transaction requiring `--resume` or `rollback` |

Export commands (`receipt`, `schema`) return `0` on successful output even when the captured host has findings or gaps so capture pipelines can hand receipts to `diff`. They return `2` on usage or write errors and `3` on a missing `--home`.

All inspection, planning, locking, review, and import commands support `--json`. The canonical `instep.receipt/v1` JSON Schema lives under [schemas/instep.receipt.v1.json](schemas/instep.receipt.v1.json).

## Status

**M0 (X-ray and proof)** and **M1 (Layered projection and security diff)** are shipped. Implemented capabilities cover ten clients (Claude Code, Codex, Antigravity, Pi, OpenCode, Copilot CLI, Grok Build, Cursor, Amp CLI, and T3 Code):

- Read-only `scan`, `why`, `budget`, `receipt`, `diff`, and `schema` with protected-target symlink refusal, Codex manual-policy verification, Amp 200-skill ceiling warnings, T3 Code provider discrepancy and duplicate MCP checks, and `$HOME`-normalized receipts (`public` and `peer` redaction).
- Zero-config `init --import` reading `.skill-lock.json`, git-tracked symlinks, and client configs read-only to emit validated `profile.toml` (`L0`) and `local.toml` (`L3`) starter files plus an explicit conflict queue.
- Six-layer additive manifest composition (`L0` through `L5`) with closed predicates, six token families, a fail-closed `local-only` taint lattice, repository workspace sandboxing, and `instep explain`.
- Pure `plan`, atomic WAL `apply` / `apply --resume`, and post-apply-verified `rollback` with comment-preserving TOML (`toml_edit`) and JSONC (`jsonc-parser` CST) edits plus advisory-locked CAS key-slice editing for `~/.claude.json`.
- Canonical `agent-tree-v1` SHA-256 tree hashing, `instep.lock/v1` verification, and deterministic `SEC-001` through `SEC-010` review diffs via `instep lock` and `instep update --review`.

Live native CLI and MCP probes, free SSH/Tailscale device pairing, and optional self-hostable or hosted cloud sync follow the milestones in [docs/ROADMAP.md](docs/ROADMAP.md).

## Build and verify

```sh
./scripts/check
```

## Documentation

- [docs/PRODUCT.md](docs/PRODUCT.md), promise, scope, non-goals, and adjacent tools
- [docs/DESIGN.md](docs/DESIGN.md), evidence grades, output rules, exit codes, and recovery
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), crate boundaries, layered merge, edit engine, and lockfile store
- [docs/SECURITY.md](docs/SECURITY.md), threat model, secret isolation, supply-chain rules, and honest limits
- [docs/ROADMAP.md](docs/ROADMAP.md), M0 through M4 milestones and verification gates
- [docs/AGENT-SUPPORT.md](docs/AGENT-SUPPORT.md), tested client versions, paths, and known gaps

## Licence

MIT. See [LICENSE](LICENSE).
