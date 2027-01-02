# Architecture

Instep separates filesystem observation, pure policy evaluation, and CLI presentation so every diagnostic decision is deterministic, offline-testable without live agents, and strictly read-only.

## Workspace structure

```text
crates/
├── instep-core/      # Pure types, MCP secret-safety helpers, diagnostics, receipts, and host-diff engine (no I/O, clock, or network)
├── instep-discover/  # Read-only filesystem and allowlist config scanner, protected-target symlink guard, streaming T3 parser, and path normalizer
└── instep-cli/       # Read-only CLI (`scan`/`inspect`, `doctor`/`status`, `why`, `budget`, `receipt`, `diff`, `schema`), structured `instep.error/v1` stderr JSON, and exit codes
```

Later M2 additions add bounded opt-in native runtime probes (`#7`, `#8`) and direct peer receipt diffing over `pair-transport` (`#9`). No crate exists before it owns real code and a distinct dependency boundary.

## Pure core (`instep-core`)

`instep-core` enforces `#![forbid(unsafe_code)]` and performs zero filesystem reads, process spawns, environment lookups, or network I/O. It owns:

- **Typed identities.** `HarnessId` (ten clients), `EvidenceGrade`, `GapReason`, `Severity`, `FindingKind`, `McpExposure`, `McpTransport`, and `RedactionMode`.
- **Diagnostics (`diagnose`).** Computes deterministic findings from a `HostSnapshot`, including protected-target redirects, missing per-client skill links (`MissingSkill` for Claude, `MissingSkillMirror` for Antigravity), missing Codex manual-invocation sidecars, cross-client rule leaks, Amp CLI's 200-skill hosted ceiling, T3 Code provider skill discrepancies and duplicate MCP ownership, supply-chain hygiene outliers, and Turn-0 byte/token estimates with explicit `ProbeNotRun` gaps for enabled MCP servers.
- **MCP secret-safety helpers (`mcp_safety`).** Pure validation helpers for POSIX environment variable identifiers, credential-free HTTP(S) URLs, and inline secret detection in CLI arguments.
- **Receipts and host diff (`to_receipt`, `compare_receipts`).** Exports `$HOME`-normalized `instep.receipt/v1` snapshots in `public` or `peer` redaction modes and classifies cross-host deltas into `unexpected_drift`, `expected_differences`, and `unverified`.

## Read-only discovery (`instep-discover`)

`instep-discover` reads only an explicit allowlist of non-secret paths:

- **Protected paths refused before opening.** `auth.json`, `.credentials.json`, `antigravity-oauth-token`, `mcp-auth.json`, `secrets.json`, any `.env*` file (including `.envrc`), SSH private keys (`id_rsa`, `id_ed25519`, `id_ecdsa`), key/certificate extensions (`*.pem`, `*.key`, `*.p12`, `*.pfx`), and credential directories (`.ssh/`, `.aws/`, `.gnupg/`, `.kube/` matched case-insensitively). Export `--out` validation also walks symlink chains step by step to refuse protected names and `.claude.json` at any hop.
- **Allowlist parsing for mixed files.** JSON MCP configs (including `~/.claude.json`) stream through `serde_json::from_reader` with `serde::de::IgnoredAny` for unrelated keys and secret-bearing fields. `~/.t3/userdata/settings.json` uses a dedicated streaming RFC 8259 scanner (`t3_json.rs`) that skips ignored fields without buffering values or parsing large numbers into `f64`. TOML (`config.toml`) and JSONC (`opencode.json[c]`, `~/.config/amp/settings.json[c]`) retain only server names, transport/enabled flags, and `[compat.*]` booleans.

## Planned M2 additions

1. **Opt-in live runtime probes and MCP schema metering (`#7`, `#8`).** Bounded read-only native CLI probes (`codex app-server`, Claude `InstructionsLoaded`, `grok inspect --json`, `copilot`, `pi`, `agy`, `opencode`) and isolated `initialize` + `tools/list` MCP probing with no `tools/call` serializer and process-group/JobObject teardown.
2. **Peer receipt diffing over `pair-transport` (`#9`).** Direct peer-to-peer receipt exchange and Ed25519 signed snapshots between paired machines (no cloud account, relay server, or local web dashboard).
