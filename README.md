# Instep

See what every coding agent on your machines actually loads, why two harnesses or hosts disagree, and what it weighs before you type.

Instep is a single-binary Rust CLI that inspects and reconciles agent setups (instructions, skills, MCP servers, hooks, and subagents) across harnesses and machines without touching credentials, model pins, or trust approvals.

## Start without config

Instep works against your existing setup with zero config files, zero accounts, zero network calls, and zero writes:

```sh
instep scan
instep why rust-craft --harness claude
instep budget
instep receipt --out receipt-mac.json
instep diff receipt-mac.json receipt-linux.json
```

Every check carries an explicit evidence grade: **reported** (native harness probe), **on-disk** (filesystem discovery only), **missing**, or **unverified** (with a reason). A file on disk is never reported as proof that an agent loaded it.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean — no unexpected drift, leaks, or failures |
| `1` | Drift, leak, or verification gap found |
| `2` | Usage error or fail-closed policy violation |
| `3` | Undetermined — required input or evidence unavailable |

All inspection commands support `--json` with stable schemas under [schemas/](schemas/).

## Status

**M0 (X-ray and proof)** is active. Currently implemented: read-only filesystem discovery across Claude Code, Codex, Antigravity, Pi, OpenCode, Copilot CLI, Grok Build, and Cursor; cross-harness drift and leak checks; Codex manual-invocation policy verification; Turn-0 byte/token estimates; portable `$HOME`-normalized `instep.receipt/v1` export; and host-to-host receipt comparison.

Layered projection (`plan`/`apply`/rollback), live native CLI and MCP probes, SSH/Tailscale pairing, and optional cloud sync follow the milestones in [docs/ROADMAP.md](docs/ROADMAP.md).

## Build and verify

```sh
./scripts/check
```

## Documentation

- [docs/PRODUCT.md](docs/PRODUCT.md) — promise, scope, non-goals, and adjacent tools
- [docs/DESIGN.md](docs/DESIGN.md) — evidence grades, output rules, exit codes, and recovery
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — pure core, adapters, layered merge, lockfile, and pairing protocol
- [docs/SECURITY.md](docs/SECURITY.md) — threat model, zero-RCE sync boundary, and honest limits
- [docs/ROADMAP.md](docs/ROADMAP.md) — M0–M4 milestones and acceptance gates
- [docs/AGENT-SUPPORT.md](docs/AGENT-SUPPORT.md) — tested harness versions, discovery paths, and known gaps

## Licence

MIT. See [LICENSE](LICENSE).
