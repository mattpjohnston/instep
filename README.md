# Instep

Inspect coding-agent setups across harnesses and machines, spot missing skills and cross-harness leaks, and estimate Turn-0 startup weight before you type.

Instep is a single-binary Rust CLI that inspects—and in upcoming milestones reconciles—agent setups across harnesses and machines without touching credentials, model pins, or trust approvals.

## Start without config

Instep works against your existing setup with zero config files, zero accounts, and zero network calls. Inspection commands (`scan`, `why`, `budget`, `diff`, and stdout `receipt`/`schema`) perform zero filesystem writes; passing `--out <path>` writes only the requested file:

```sh
instep scan
instep why rust-craft --harness claude
instep budget
instep receipt --out receipt-mac.json
instep diff receipt-mac.json receipt-linux.json
```

Every check carries an explicit evidence grade: **reported** (native harness probe, M2), **on-disk** (filesystem discovery only), **missing**, or **unverified** (with a reason). A file on disk is never reported as proof that an agent loaded it.

## Exit codes

For diagnostic and verification commands (`scan`, `why`, `budget`, `diff`):

| Code | Meaning |
| --- | --- |
| `0` | Clean — no actionable findings, unexpected drift, or unverified coverage gaps |
| `1` | Actionable findings, missing resource, or unexpected cross-host drift detected |
| `2` | Usage error, invalid input, or unsupported receipt schema |
| `3` | Undetermined — missing input/harness or unverified coverage gaps prevent a clean verdict |

Export commands (`receipt`, `schema`) return `0` on successful output even when the captured host has findings or gaps (so capture pipelines can hand receipts to `diff`), `2` on usage or write errors, and `3` on a missing `--home`.

All inspection and diff commands support `--json`. M0 publishes the canonical `instep.receipt/v1` JSON Schema under [schemas/instep.receipt.v1.json](schemas/instep.receipt.v1.json); schemas for remaining command outputs are planned for M1.

## Status

**M0 (X-ray and proof)** is active. Currently implemented: read-only global filesystem discovery across Claude Code, Codex, Antigravity, Pi, OpenCode, Copilot CLI, Grok Build, and Cursor; cross-harness drift, protected-target redirect, and leak checks; Codex manual-invocation policy verification; Turn-0 byte/token estimates; portable `$HOME`-normalized `instep.receipt/v1` export (`public` and `peer` redaction); and host-to-host receipt comparison.

Layered projection (`plan`/`apply`/rollback), repository-scope discovery, hook and subagent inspection, live native CLI and MCP probes, SSH/Tailscale pairing, and optional cloud sync follow the milestones in [docs/ROADMAP.md](docs/ROADMAP.md).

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
