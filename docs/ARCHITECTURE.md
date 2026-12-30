# Architecture

Instep separates **observation**, **pure policy/comparison**, and **bounded projection** so every decision is deterministic, testable without live harnesses, and safe to resume after crashes.

## Workspace structure

```text
crates/
├── instep-core/      # Pure types, evidence grades, diagnostics, receipt schema, and host-diff engine (no I/O, clock, or network)
├── instep-discover/  # Read-only filesystem & allowlist config scanner, path normalizer, and Turn-0 weight estimator
└── instep-cli/       # CLI argument parsing, calm human tables, JSON output, schema generator, and exit codes
```

As M1–M3 land, additional crates split cleanly along real boundaries (`instep-store` for canonical tree locking and git fetch, `instep-edit` for comment-preserving `toml_edit`/`jsonc-parser` projection + WAL journal, `instep-probes` for opt-in native CLI and read-only MCP `tools/list` probes, and `instep-sync` for signed pairing and Cloudflare relay transport). No crate is created before it has real code and a distinct dependency boundary.

## Pure core (`instep-core`)

`instep-core` enforces `#![forbid(unsafe_code)]` and performs zero filesystem reads, process spawns, environment lookups, or network I/O. It owns:

- **Typed identities:** `HarnessId`, `EvidenceGrade`, `GapReason`, `Severity`, `FindingKind`, `ExposureMode`, `TokenEstimate`.
- **Diagnostics (`diagnose`):** Given an observed `HostSnapshot`, computes deterministic findings:
  - Protected-target symlink redirects (`ProtectedPathRedirect`) when an inspected path resolves to a protected credential store.
  - Per-harness skill coverage gaps against the canonical `~/.agents/skills` inventory (`MissingSkill` for Claude; separate `MissingSkillMirror` for Antigravity's optional mirror directory).
  - Missing Codex manual-invocation sidecars (`agents/openai.yaml`) on skills declaring top-level `disable-model-invocation: true`.
  - Cross-harness compatibility leaks (Grok inheriting Cursor or Claude rules, Copilot loading `.claude/rules/*.md` from `$HOME`, OpenCode inheriting `~/.claude/skills/synced/` without isolation, and project `CLAUDE.local.md` shadowing `AGENTS.md`).
  - Supply-chain and hygiene signals (skills containing `scripts/`, unpinned `npx`/`pnpm dlx`/`bunx` `@latest` references, and `SKILL.md` bodies exceeding 500 lines).
  - Startup Turn-0 weight accounting per harness, keeping `measured`, `estimated`, and `unverified` gaps (including `ProbeNotRun` for enabled MCP servers) strictly separate.
- **Explanation (`explain`):** Traces a named skill (shared or harness-dedicated) or instruction path fragment across detected harnesses with exact paths and evidence grades.
- **Normalized receipts (`instep.receipt/v1`):** Versioned, `$HOME`-normalized JSON record suitable for offline comparison and CI archiving, with `public` (identifier-redacted) and `peer` redaction modes.
- **Host comparison (`compare_receipts`):** Diffs two `instep.receipt/v1` receipts into `unexpected_drift`, `expected_differences`, and `unverified` buckets (catching shared-skill count and auto/manual split drift, instruction path/byte drift, finding-count changes, MCP server drift, and dedicated/missing skill swaps while classifying parse/read/protected gaps and public-redacted identifiers as `unverified` rather than false drift; probe-derived `auth_delta` arrives in M2).

## Discovery and strict native boundaries (`instep-discover`)

`instep-discover` inspects only an explicit allowlist of non-secret global paths (plus project-level `AGENTS.md` / `CLAUDE.local.md` / `CLAUDE.md` shadow detection):

- **Protected paths actively refused:** `auth.json`, `.credentials.json`, `antigravity-oauth-token`, `mcp-auth.json`, any `.env*` file (including `.envrc`), SSH private keys (`id_rsa`, `id_ed25519`, `id_ecdsa`), key/certificate extensions (`*.pem`, `*.key`, `*.p12`, `*.pfx`), and credential directories (`.ssh/`, `.aws/`, `.gnupg/`, `.kube/`). Every inspected file and directory checks both raw symlink targets and canonical resolution before opening or traversing and refuses redirects to protected targets. Browser profiles, SQLite session histories, OS keychains, and reserved directories (`~/.claude/skills/synced/`, `.system/`, `.trash/`, `.staging/`) are outside the discovery allowlist and are never read in M0.
- **Allowlist parsing for mixed files:**
  - JSON MCP configs (including mixed `~/.claude.json`) are parsed via streaming deserialization (`serde_json::from_reader` with `serde::de::IgnoredAny` for command/URL/unrelated fields) so no full-file DOM is constructed and no OAuth, account, header, URL, or command values are retained.
  - TOML configs (`~/.codex/config.toml`, `~/.grok/config.toml`) and OpenCode JSON/JSONC configs (`opencode.json[c]`) are parsed in memory solely to extract MCP server names, transport/enabled flags, and `[compat.*]` booleans; unrelated sections and raw values are discarded immediately and never stored in snapshots or receipts.
- **Path normalization:** Host-specific home roots (`/Users/<user>`, `/home/<user>`, `C:\Users\<user>`) normalize to `${HOME}` before entering receipts so macOS, Linux, and Windows machines compare cleanly without false positives.

## Planned M1–M3 architecture (data-format seams)

The data model is designed from M0 so later milestones require no breaking rewrites:

1. **Six-layer additive composition (M1):** `L0 base (git profile.toml)` → `L1 platform (os/arch)` → `L2 profile/role/host` → `L3 local-private (~/.config/instep/local.toml, taint-fenced out of git)` → `L4 repo (.agents/manifest.toml, workspace-sandboxed)` → `L5 repo-local (gitignored)`. Predicates stay closed and non-Turing-complete (`os`, `arch`, `distro`, `host`, `profile`, `role`, `harness_installed`, `env_set`, `not`).
2. **Comment-preserving edits & ownership ledger (M1):** `toml_edit` for TOML (`~/.codex/config.toml`, `~/.grok/config.toml`) and `jsonc-parser` CST for JSONC (`opencode.jsonc`, Copilot settings). Writes track owned leaves in a local ledger with WAL journal rollback and live-process/CAS guards for `~/.claude.json`.
3. **Canonical `agent-tree-v1` lockfile & update diff (M1):** Platform-independent SHA-256 tree hash over confined `O_NOFOLLOW` walks (rejecting traversal, escaping symlinks, and APFS/NTFS case collisions), paired with deterministic static risk checks (`SEC-001..SEC-010`) before applying any upstream update.
4. **Opt-in live probes & MCP schema metering (M1–M2):** Bounded read-only native CLI probes (`grok inspect --json`, `copilot skill/instruction list --json`, `pi mcp list --json`, `codex mcp list --json`, `claude mcp/plugin list`, `agy mcp list`, `opencode debug`) and isolated `initialize` + `tools/list` MCP probing (no `tools/call` serializer, process-group/JobObject teardown).
5. **Signed pairing & optional Cloudflare sync (M2–M3):** Ed25519 device-signed immutable revision snapshots with TUF-style rollback high-water marks and device-local execution approval records. A `Transport` trait is introduced once a second transport (SSH/Tailscale pairing) lands in M2, followed by an open-source self-hostable Cloudflare Worker (hibernating Durable Objects + D1 + R2) backing both Personal Cloud and Team Fleet Cloud in M3.
