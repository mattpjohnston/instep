# Instep

Inspect, import, update, and sync coding-agent setups across ten clients and multiple machines without touching credentials, model pins, or trust approvals.

Instep is a single-binary Rust CLI built for both agent callers and humans. It manages instructions, local and pinned git skills, supporting files, portable subagents, and secret-free MCP servers across Claude Code, Codex, Antigravity, Pi, OpenCode, Copilot CLI, Grok Build, Cursor, Amp CLI, and T3 Code.

## Agent-first daily loop

Install the bundled first-party `instep` skill once so your coding agents know how to drive `instep` cleanly, then let your agent inspect and sync via `--json`.

```sh
instep skill install
instep status --json
instep init --import --json
instep sync --dry-run --json
instep sync --json
```

`instep status --json` combines host inspection, Turn-0 budget, unfinished WAL checks, planned drift, adoptable unmanaged MCP servers, and prioritized `next_actions` in one read-only call. Passing `--json` to any command also formats `stderr` failures as structured `instep.error/v1` JSON with stable error codes and recovery commands.

## Add, adopt, remove, and update

Mutate manifests with comment-preserving `toml_edit` writers, atomic symlink-preserving writes, and automatic rollback if reconciliation hits an unowned conflict.

```sh
instep adopt mcp
instep adopt mcp --all
instep add skill owner/repo --include my-skill
instep add skill ~/dotfiles/skills --id personal
instep add mcp stripe --url https://mcp.stripe.com
instep add mcp linear --command npx --arg -y --arg @linear/mcp --env-ref LINEAR_API_KEY
instep add file ~/dotfiles/.agents/routing.md ~/.agents/routing.md
instep remove mcp stripe
instep update
instep rollback <txid>
```

Remote OAuth HTTP MCP servers declared with a clean `url` and no inline credentials are adopted and synced automatically, while each client runs its own local OAuth login flow. Instep never opens, copies, or stores literal secrets or OAuth credential token files (`auth.json`, `.credentials.json`, `mcp-auth.json`, `secrets.json`, `antigravity-oauth-token`, or `~/.claude.json` account state).

## Diagnostics and cross-host receipts

Inspection commands (`status`, `scan`, `why`, `budget`, `diff`, `explain`, `plan`, `sync --dry-run`, `adopt mcp`, and stdout `receipt`/`schema`) perform zero filesystem writes and zero network calls. Passing `--out <path>` writes only the requested file.

```sh
instep scan
instep why rust-craft --harness claude
instep explain instruction:global
instep budget
instep receipt --out receipt-mac.json
instep diff receipt-mac.json receipt-linux.json
```

Pin staged skill trees or review local directory diffs (`SEC-001` through `SEC-010`) directly:

```sh
instep lock ./skills/my-skill --name my-skill --source-url https://github.com/org/repo.git --commit <sha> --out instep.lock
instep lock ./skills/my-skill --name my-skill --verify instep.lock
instep update --review ./old-skill ./new-skill
```

Every inspection check carries an explicit evidence grade (`reported` in M2, `on-disk`, `missing`, or `unverified` with a reason). A file on disk is never reported as proof that an agent loaded it.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean verdict, converged `status`/`plan`/`sync`, or successful export, import, mutation, or rollback |
| `1` | Actionable findings, missing resource, unexpected cross-host drift, or pending drift in `status`, `plan`, or `sync --dry-run` |
| `2` | Usage error, invalid input, manifest/taint violation, overwrite refusal, unowned conflict, or unapproved `update` security findings |
| `3` | Undetermined verdict caused by a missing input/client, uncached `--offline` skill, or unverified coverage gaps |
| `4` | Concurrency or recovery state, such as a concurrent `~/.claude.json` write, post-apply edit on rollback, or unfinished WAL transaction requiring `sync --resume` or `rollback <txid>` |

Export commands (`receipt`, `schema`) return `0` on successful output even when the captured host has findings or gaps so capture pipelines can hand receipts to `diff`.

The canonical `instep.receipt/v1` JSON Schema lives under [schemas/instep.receipt.v1.json](schemas/instep.receipt.v1.json).

## Status

**M0 (X-ray and proof)**, **M1 (Layered projection and security diff)**, and **M1.5 (Agent-first CLI, skill materialization, and daily driver)** are shipped across ten clients:

- Read-only `status`, `scan`, `why`, `budget`, `receipt`, `diff`, and `schema` with protected-target symlink refusal, Codex manual-policy verification, Amp 200-skill ceiling warnings, T3 Code provider discrepancy and duplicate MCP checks, and `$HOME`-normalized receipts.
- Read-only `init --import` and `adopt mcp` importing `.skill-lock.json`, git-tracked symlinks, supporting docs (`[[files]]`), agent definitions (`[agents]`), and clean secret-free OAuth/env-ref MCP servers into validated `profile.toml` (`L0`), `local.toml` (`L3`), and starter `instep.lock`.
- Six-layer additive manifest composition (`L0` through `L5`) with closed predicates, six token families, a fail-closed `local-only` taint lattice, repository workspace sandboxing, and `explain`.
- Content-addressed bare-mirror git skill fetcher and read-only cache under `${XDG_CACHE_HOME}/instep/{git,store,overlays}`, including read-only Codex manual-only overlays, unified local and git skill materialization, and `--offline` fail-closed verification.
- Agent-first `sync` / `sync --dry-run` / `sync --resume`, comment-preserving `add`, `remove`, and git-aware `update` with automatic `SEC-001` through `SEC-010` review, atomic WAL projection, advisory-locked CAS key-slice editing for `~/.claude.json`, structured `instep.error/v1` stderr errors, and bundled `skills/instep/SKILL.md` (`instep skill install`).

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
