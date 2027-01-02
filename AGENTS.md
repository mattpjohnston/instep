# Working on Instep

Read [README.md](README.md), [docs/PRODUCT.md](docs/PRODUCT.md), [docs/DESIGN.md](docs/DESIGN.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/SECURITY.md](docs/SECURITY.md) before changing behaviour.

## Core invariants

- **Never open or read credential stores.** Instep must never read, copy, hash, or log `auth.json`, `.credentials.json`, `antigravity-oauth-token`, `mcp-auth.json`, `secrets.json`, `.env*`, or secret values inside mixed state files such as `~/.claude.json`.
- **Keep observed evidence separate from inferred state.** Files on disk are `on-disk`, never `reported`. Missing probes or unauthenticated servers are `unverified` with an explicit `gap_reason`, never folded into `0`.
- **Keep `instep-core` pure.** No filesystem I/O, processes, clocks, environment lookups, or network dependencies in `crates/instep-core`.
- **Never weaken safety checks.** `#![forbid(unsafe_code)]`, strict clippy pedantic, and no `.unwrap()` / `.expect()` / `panic!()` on runtime paths.
- **Test at the public boundary.** Add external integration and CLI subprocess tests under `tests/` using isolated temporary homes and synthetic fixtures. Never include real user paths, personal hostnames, or private config files in fixtures.
- **Keep `schemas/instep.receipt.v1.json` in sync.** Regenerate with `cargo run -p instep-cli -- schema --out schemas/instep.receipt.v1.json` whenever the receipt schema changes; `scripts/check` verifies it matches.

## Verification

Run `./scripts/check` before committing or opening a pull request. It runs formatting, strict clippy, full tests, schema drift verification, release-clean build checks, and `shellcheck`. Keep local scratch notes (`brief.md`, `progress.md`) out of git.
