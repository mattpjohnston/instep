# Security and threat model

Instep inspects—and in later milestones projects—instructions, skills, MCP server configurations, and lifecycle hooks across developer machines. Because agent skills and hooks can trigger arbitrary shell execution, security boundaries are release-blocking invariants.

## In-scope threats and boundaries

### 1. Credential and secret isolation
- Instep actively refuses to open or traverse protected credential files and directories (`auth.json`, `.credentials.json`, `antigravity-oauth-token`, `mcp-auth.json`, any `.env*` file including `.envrc`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `.ssh/`, `.aws/`, `.gnupg/`, `.kube/`, `*.pem`, `*.key`, `*.p12`, `*.pfx`), both directly and through symlinks, reporting `ProtectedPathRedirect` with `GapReason::ProtectedTarget`. OS keychains, browser profiles, SQLite session histories, and reserved directories (`~/.claude/skills/synced/`) sit outside M0's discovery allowlist and are never queried.
- Mixed native JSON state files (such as `~/.claude.json`) are parsed via streaming allowlist deserialization (`serde_json::from_reader` + `serde::de::IgnoredAny`) without building a DOM or retaining unrelated keys, command values, URLs, or headers. TOML and JSONC configs retain only MCP server names, transport/enabled flags, and `[compat.*]` booleans.
- Receipts (`instep.receipt/v1`) normalize `$HOME` paths, never emit raw environment values, bearer tokens, URLs, or command strings, use bounded surface categories in gaps, and in `--redact public` mode redact host IDs, dedicated/missing skill names, MCP server names, non-standard external paths, and gap details.

### 2. Default read-only safety
- `instep scan`, `why`, `budget`, `diff`, and stdout `receipt`/`schema` perform zero filesystem writes, zero network calls, and execute zero untrusted skill scripts, hooks, or MCP servers. Passing `--out <path>` to `receipt` or `schema` writes only the requested output file.
- Any native probe that initializes vendor auth/extension loaders (such as `codex debug prompt-input`) or spawns a trusted stdio MCP server for `tools/list` runs only behind an explicit opt-in flag (`--probe-native` / `--probe-mcp`) with hard timeouts and process-group/JobObject cleanup.
- The MCP probe client never implements or emits `tools/call`, `resources/read`, or `prompts/get`.

### 3. Supply-chain integrity and `local-only` taint isolation (M1+)
- Remote sources are verified against `[trust]` allowlists and pinned by git commit SHA + canonical `agent-tree-v1` SHA-256 tree digest inside a confined `O_NOFOLLOW` staging directory (rejecting `../` traversal, external symlinks, special files, Windows reserved names, and APFS/NTFS case collisions).
- `instep update --review` blocks activation on deterministic risk diffs: `disable-model-invocation: true → false` flips, new binary/archive/`node_modules` payloads, pipe-to-shell droppers (`curl|sh`, `irm|iex`), hidden Unicode bidi/tag characters, new/changed `scripts/`, credential path references, hook/MCP command mutations, and unpinned `@latest` runners.
- Private `L3` overlays (`local-private`) carry a fail-closed taint flag and are rejected if referenced from git-tracked manifests or projected into tracked repository working trees.

### 4. Zero-RCE boundary for paired sync and hosted cloud (M2–M3)
**Core invariant:** *Compromise of a sync relay, Worker, D1 database, R2 bucket, or hosted web dashboard alone cannot enroll a new device, forge a trusted configuration revision, or cause the trusted local CLI to activate new executable configuration.*

- Devices verify Ed25519 signatures against a locally pinned signed device roster and enforce monotonic rollback/freeze high-water marks.
- Because a compromised web server controls the JavaScript it serves, the hosted dashboard never holds execution authority: remote changes are submitted as **proposals** and become active only after a paired device inspects the diff, verifies signatures, and enforces device-local capability approvals (digest-bound for scripts, hooks, stdio MCPs, dynamic skill context, and any weakening of guardrails).
- Ephemeral VM / cloud-agent grants are single-use, short-lived, pinned to one manifest digest, and hold zero signing authority.

## Explicit out-of-scope threats and honest limits

- **Semantic safety of approved instructions:** Plain Markdown can still persuade an agent with terminal permissions to run destructive commands. Static checks surface byte changes and executable constructs; they do not prove arbitrary prose is benign or prompt-injection-proof.
- **Compromised local OS user account or compromised signing device:** If an attacker controls the local user session or an already-enrolled signing key, they act with that user's authority until the device is revoked.
- **Approved executables:** Once a user explicitly approves a script, hook, or MCP server digest, it executes under the host harness's privileges.
- **Availability and metadata on hosted relays:** A compromised cloud relay can delay, withhold, or deny service (mitigated by visible staleness labels and offline fallback to local files/Git).

## Supply-chain hygiene in this repository

- `#![forbid(unsafe_code)]` across the Rust workspace.
- Locked dependency resolution (`--locked`), strict `clippy::pedantic -D warnings`, and `deny.toml` banning wildcard versions, yanked crates, and unknown registries (checked via `cargo-deny` when installed).
- Dependencies are pinned via `Cargo.lock` (`--locked`); once crates are cached, the test suite (`cargo test --locked --workspace`) makes zero network calls during execution and works with `--offline`. GitHub Actions checks out with `persist-credentials: false` and installs `shellcheck` during runner setup before running `./scripts/check`.

## Reporting

Report security issues privately to the repository owner without attaching tokens, credentials, or unredacted private configuration files.
