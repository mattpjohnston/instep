# Architecture

Instep separates observation, pure policy evaluation, structural editing, and content-addressed skill verification so every decision is deterministic, testable without live agents, and safe to resume after crashes.

## Workspace structure

```text
crates/
├── instep-core/      # Pure types, MCP secret-safety helpers, diagnostics, 6-layer L0-L5 manifest resolver, taint lattice, planner, and host-diff engine (no I/O, clock, or network)
├── instep-discover/  # Read-only filesystem and allowlist config scanner, safe MCP adoption classifier, local skill resolver, path normalizer, and `init --import` starter manifest generator
├── instep-edit/      # Comment-preserving TOML/JSONC writers, manifest `toml_edit` mutators, strict-JSON key-slice + CAS guard for ~/.claude.json, ownership ledger, and secret-free WAL
├── instep-store/     # Confined O_NOFOLLOW `agent-tree-v1` SHA-256 tree hashing, bare-mirror git store cache, read-only Codex overlays, `instep.lock/v1` verification, and SEC-001..SEC-010 security diff rules
└── instep-cli/       # CLI argument parsing, agent-first `status`/`sync`/`adopt`/`add`/`remove`/`update`/`skill`, structured `instep.error/v1` stderr JSON, human tables, schema generator, and exit codes
```

Later milestones add `instep-probes` for opt-in native CLI and read-only MCP `tools/list` probes (M2) and `instep-sync` for signed pairing and Cloudflare relay transport (M2 and M3). No crate exists before it owns real code and a distinct dependency boundary.

## Pure core (`instep-core`)

`instep-core` enforces `#![forbid(unsafe_code)]` and performs zero filesystem reads, process spawns, environment lookups, or network I/O. It owns:

- **Typed identities.** `HarnessId` (ten clients), `EvidenceGrade`, `GapReason`, `Severity`, `FindingKind`, `McpExposure`, `JsoncMcpLayout`, `LayerKind`, and `Taint`.
- **Diagnostics (`diagnose`).** Computes deterministic findings from a `HostSnapshot`, including protected-target redirects, missing per-client skill links (`MissingSkill` for Claude, `MissingSkillMirror` for Antigravity), missing Codex manual-invocation sidecars, cross-client rule leaks, Amp CLI's 200-skill hosted ceiling, T3 Code provider skill discrepancies and duplicate MCP ownership, supply-chain hygiene outliers, and Turn-0 byte/token estimates with explicit `ProbeNotRun` gaps for enabled MCP servers.
- **Six-layer additive manifest resolver (`manifest`).** Resolves `L0 base`, `L1 platform`, `L2 profile`, `L3 local-private`, `L4 repo`, and `L5 repo-local` in deterministic order. Supports closed non-Turing-complete predicates (`os`, `arch`, `distro`, `host`, `profile`, `role`, `harness_installed`, `env_set`, depth-1 `not`), six closed interpolation families (`HOME`, `XDG_*`, `PROFILE_DIR`, `LOCAL_DIR`, `REPO_ROOT`, `BIN:<name>`), a fail-closed `local-only` taint lattice preventing private assets from leaking into tracked layers or repo trees, and strict repository workspace sandboxing for `L4` and `L5`.
- **Pure projection planner (`plan`).** Builds deterministic `ProjectionPlan` operations (`EnsureSymlink`, `SeedOnceFile`, `WriteCodexManualSidecar`, `TomlSetMcp`, `TomlRemoveMcp`, `TomlSetCompat`, `JsoncSetMcp`, `JsoncRemoveMcp`, `JsonKeySliceSetMcp`, `JsonKeySliceRemoveMcp`, `RemoveManagedPath`) while honoring `hands_off` exclusions, reserved skill directories, repository ownership scopes, and non-duplicating T3 Code MCP defaults.
- **Receipts and host diff (`to_receipt`, `compare_receipts`).** Exports `$HOME`-normalized `instep.receipt/v1` snapshots in `public` or `peer` redaction modes and classifies cross-host deltas into `unexpected_drift`, `expected_differences`, and `unverified`.

## Discovery and read-only import (`instep-discover`)

`instep-discover` reads only an explicit allowlist of non-secret paths:

- **Protected paths refused before opening.** `auth.json`, `.credentials.json`, `antigravity-oauth-token`, `mcp-auth.json`, `secrets.json`, any `.env*` file (including `.envrc`), SSH private keys (`id_rsa`, `id_ed25519`, `id_ecdsa`), key/certificate extensions (`*.pem`, `*.key`, `*.p12`, `*.pfx`), and credential directories (`.ssh/`, `.aws/`, `.gnupg/`, `.kube/`). Every file and directory checks both raw symlink targets and canonical resolution before opening or traversing.
- **Allowlist parsing for mixed files.** JSON MCP configs (including `~/.claude.json` and `~/.t3/userdata/settings.json`) stream through `serde_json::from_reader` with `serde::de::IgnoredAny` for unrelated keys and secret-bearing fields. TOML (`config.toml`) and JSONC (`opencode.json[c]`, `~/.config/amp/settings.json[c]`) retain only server names, transport/enabled flags, and `[compat.*]` booleans.
- **Read-only host importer and MCP adoption (`import.rs`, `mcp_adopt.rs`).** Powers `instep init --import` and `instep adopt mcp`. Reads `~/.agents/.skill-lock.json`, git-tracked skill symlinks, supporting `~/.agents/*.md` files, instruction symlinks, client agent definitions, and client MCP configs without modifying client files. Groups upstream skills by `(sourceUrl, commit)` while preserving renames, collapses git-tracked symlinks into tracked local blocks, routes untracked local skills to `L3` (`local.toml`), adopts clean secret-free remote OAuth HTTP and harness-syntax env-ref stdio MCP servers, queues literal secrets, conflicting exposures, legacy layouts, and credential URLs as conflicts without allocating or echoing secret values, and validates generated TOML with `parse_manifest_toml` before returning.

## Structural edit engine and WAL (`instep-edit`)

`instep-edit` executes planned edits safely and reversibly:

- **Comment-preserving writers.** Uses `toml_edit` for Codex and Grok `config.toml`, `jsonc-parser` CST for OpenCode (`mcp.servers`), Copilot (`mcpServers`), and Amp CLI (`amp.mcpServers`), and strict-JSON CST key-slice edits for `~/.claude.json`, Antigravity (`serverUrl`), Pi, Cursor, and T3 Code.
- **Mixed-state `~/.claude.json` CAS guard (`cas.rs`).** Acquires a non-blocking exclusive advisory lock (`File::try_lock`), inspects the target server via streaming `IgnoredAny` without buffering unrelated keys on read-only paths, computes 8 KiB streaming SHA-256 fingerprints, and verifies both locked descriptor hash and live `(dev, ino, len, mtime)` before atomic `rename`.
- **Secret-free WAL journal and ownership ledger (`wal.rs`).** Persists `instep.tx/v1` entries and pre-images containing only env-var references, symlink targets, and SHA-256 digests (never raw file contents or credentials). Rendered portable agent files (`WriteManagedFile`) are backed by owner-only `0600` `<state_dir>/blobs/<sha256>` snapshots strictly for Instep-owned rendered definitions so updates, prunes, and rollbacks stay reversible without storing raw blobs in `tx/*.json`. Tracks owned paths, config keys, managed-key SHA-256 digests, and per-repo ownership scopes in `instep.ledger/v1` so pruning never removes user-edited files or another repository's entries. Supports idempotent `apply --resume` after crashes and post-apply-verified `rollback <txid>`.

## Content-addressed store and security diff (`instep-store`)

`instep-store` pins, fetches, verifies, and audits skill trees:

- **Confined tree hashing (`walk.rs`, `tree.rs`).** Walks directories via `openat` + `O_NOFOLLOW` on Unix, rejecting symlinks, special files (FIFOs/sockets/devices), protected credential filenames, control characters, Windows reserved names, and APFS/NTFS case collisions. Produces canonical `agent-tree-v1` SHA-256 digests over sorted POSIX paths, executable bits, and raw bytes, plus parsed `SKILL.md` frontmatter metadata (`disable-model-invocation`, `allowed-tools`, decoded description bytes) and `.mcp.json` / `hooks:` digests.
- **Bare-mirror git store and read-only overlays (`fetch.rs`).** Fetches pinned commits into file-locked bare mirrors under `${XDG_CACHE_HOME}/instep/git/` without checking out an untrusted working tree, streams validated blobs under size and timeout caps into read-only `store/<hex>` directories (`0555` dirs, `0444`/`0555` files), and builds sibling read-only `overlays/<hex>-codex-manual` directories with a real read-only `SKILL.md` copy and `agents/openai.yaml` sidecar so Codex loads manual-only git skills without mutating immutable store trees.
- **Deterministic lockfile (`lock.rs`).** Reads, validates, writes, and verifies `instep.lock/v1` with credential-free URL checks and 40/64-character hex commit SHA enforcement.
- **Security diff rules (`diff.rs`, `signals.rs`).** Evaluates `SEC-001` through `SEC-010` across two staged trees and optional git-ref transitions, failing closed on `MEDIUM` and higher findings until explicitly approved.

## Planned M2 and M3 additions

1. **Opt-in live probes and MCP schema metering (M2).** Bounded read-only native CLI probes (`grok`, `copilot`, `pi`, `codex`, `claude`, `agy`, `opencode`) and isolated `initialize` + `tools/list` MCP probing with no `tools/call` serializer and process-group/JobObject teardown.
2. **Signed pairing and optional Cloudflare sync (M2 and M3).** Ed25519 device-signed immutable revision snapshots with rollback high-water marks and device-local execution approval records. A `Transport` trait lands with SSH/Tailscale pairing in M2, followed by an open-source self-hostable Cloudflare Worker (hibernating Durable Objects, D1, and R2) backing Personal Cloud and Team Fleet Cloud in M3.
