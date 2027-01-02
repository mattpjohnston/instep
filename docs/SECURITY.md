# Security and threat model

Instep inspects coding-agent instructions, skills, MCP server declarations, and policy sidecars across developer machines. Because agent config directories sit next to OAuth tokens, API keys, and mixed native state files, secret isolation and strict read-only operation are release-blocking invariants.

## In-scope threats and boundaries

### 1. Credential and secret isolation
- Instep refuses to open, read, traverse, or write protected credential files and directories (`auth.json`, `.credentials.json`, `antigravity-oauth-token`, `mcp-auth.json`, `secrets.json`, any `.env*` file including `.envrc`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `.ssh/`, `.aws/`, `.gnupg/`, `.kube/` matched in any case, `*.pem`, `*.key`, `*.p12`, `*.pfx`), directly or through symlinks. Discovery reports `ProtectedPathRedirect` with `GapReason::ProtectedTarget`; CLI file-path validation (`diff` receipt inputs and `--out` exports) walks symlink chains step by step and fails closed with exit code `2`.
- Mixed native JSON state files (`~/.claude.json`) are refused as CLI file arguments (`diff` inputs and `--out` targets) and outside Claude's allowlisted MCP reader. Claude MCP discovery inspects only `mcpServers.<name>` via streaming deserialization (`serde_json::from_reader` with `serde::de::IgnoredAny`) without building a full DOM. T3 Code settings (`~/.t3/userdata/settings.json`) stream through a dedicated RFC 8259 scanner that skips unrelated keys and secret headers without buffering them.
- Receipts (`instep.receipt/v1`) normalize `$HOME` paths, omit environment values, bearer tokens, URLs, and command strings, bound gap surface names, and in `--redact public` mode redact host IDs, dedicated/missing skill names, MCP server names, external paths, and gap details.

### 2. Strictly read-only inspection
- `instep doctor` (`status`), `scan` (`inspect`), `why`, `budget`, `diff`, and stdout `receipt`/`schema` perform zero filesystem writes, zero network calls, and execute zero untrusted skill scripts, hooks, or MCP servers.
- Both `diff` receipt inputs and `--out <path>` exports (`receipt`, `schema`) enforce `ensure_safe_path` before opening or writing any file; `--out <path>` writes only the requested export file.
- Future native probes that invoke vendor CLIs or trusted stdio MCP servers for `tools/list` (M2) will run only behind explicit opt-in flags with hard timeouts and process-group/JobObject cleanup, and will never implement `tools/call`, `resources/read`, or `prompts/get`.

### 3. Peer receipt integrity (M2)
- Future `pair-transport` peer receipt diffing verifies Ed25519 signatures against locally paired device identities and remains strictly read-only: receiving a peer receipt never mutates local harness configurations.

## Explicit out-of-scope threats and honest limits

- **Semantic safety of instructions.** Plain Markdown can persuade an agent with terminal permissions to run destructive commands. Static discovery reports sizes, leaks, and unpinned runners; it does not certify prose against prompt injection.
- **Compromised local OS user account.** An attacker controlling the local user session already has full access to local config and credential files.
- **Runtime behavior before M2 probes.** `on-disk` discovery cannot prove what a running harness actually loaded in memory; unprobed surfaces stay labeled `on-disk` or `unverified` with explicit `gap_reason` values.

## Supply-chain hygiene in this repository

- `#![forbid(unsafe_code)]` across the entire Rust workspace.
- Locked dependency resolution (`--locked`), strict `clippy::pedantic -D warnings`, zero `#[allow(...)]` overrides, and `deny.toml` banning wildcard versions, yanked crates, and unknown registries.
- Dependencies are pinned via `Cargo.lock`. Once crates are cached, `cargo test --locked --offline --workspace` makes zero network calls. GitHub Actions checks out with `persist-credentials: false` before running `./scripts/check`.

## Reporting

Report security issues privately to the repository owner without attaching tokens, credentials, or unredacted private configuration files.
