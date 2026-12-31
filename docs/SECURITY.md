# Security and threat model

Instep inspects and reconciles instructions, skills, MCP server configurations, and policy sidecars across developer machines. Because agent skills and hooks can trigger arbitrary shell execution, security boundaries are release-blocking invariants.

## In-scope threats and boundaries

### 1. Credential and secret isolation
- Instep refuses to open, read, traverse, or write protected credential files and directories (`auth.json`, `.credentials.json`, `antigravity-oauth-token`, `mcp-auth.json`, `secrets.json`, any `.env*` file including `.envrc`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `.ssh/`, `.aws/`, `.gnupg/`, `.kube/`, `*.pem`, `*.key`, `*.p12`, `*.pfx`), directly or through symlink chains and symlinked ancestor directories. Discovery reports `ProtectedPathRedirect` with `GapReason::ProtectedTarget`; edit and import paths fail closed with exit code `2`.
- Mixed native JSON state files (`~/.claude.json`) are refused as manifests, symlinks, seed sources, or non-slice targets. Discovery and read-only planning inspect only `mcpServers.<name>` via streaming deserialization (`serde_json::from_reader` with `serde::de::IgnoredAny`) without building a full DOM. Mutations acquire an exclusive advisory lock (`File::try_lock`), preserve unrelated keys verbatim via strict-JSON CST, and verify both locked-descriptor SHA-256 and live `(dev, ino, len, mtime)` before atomic `rename`.
- Manifests, plans, ownership ledgers (`instep.ledger/v1`), and WAL transaction journals (`instep.tx/v1`) accept only environment-variable names (`env_refs`, `header_env_refs`) and credential-free HTTP(S) URLs. Secret-free remote OAuth HTTP MCP servers (`url = "https://..."` with no inline credentials) are adopted and projected cleanly so each client runs its own local OAuth login flow, while OAuth credential token files and `~/.claude.json` account slices remain strictly untouched. Literal tokens, auth headers, query/fragment URLs, and raw file contents are rejected or redacted to SHA-256 digests before entering `tx/*.json` journals. Rendered portable agent definitions (`WriteManagedFile`) are stored separately in owner-only `0600` `<state_dir>/blobs/<sha256>` files strictly for Instep-owned non-secret agent files, never arbitrary user files or credentials. External hand-edits to owned MCP entries or managed files are detected via stored SHA-256 digests and preserved rather than overwritten or journaled.
- Receipts (`instep.receipt/v1`) normalize `$HOME` paths, omit environment values, bearer tokens, URLs, and command strings, bound gap surface names, and in `--redact public` mode redact host IDs, dedicated/missing skill names, MCP server names, external paths, and gap details.

### 2. Default read-only safety
- `instep status`, `scan`, `why`, `budget`, `diff`, `explain`, `plan`, `sync --dry-run`, preview `adopt mcp`, and stdout `receipt`/`schema` perform zero filesystem writes, zero network calls, and execute zero untrusted skill scripts, hooks, or MCP servers. Passing `--out <path>` to `receipt`, `schema`, or `lock` writes only the requested file (and `lock` refuses `--out` paths inside `skill_dir`). `instep init --import` writes only `profile.toml`, `local.toml`, and (when upstream skills are imported) starter `instep.lock` in `--out-dir` and never modifies client files.
- Future native probes that initialize vendor loaders or spawn trusted stdio MCP servers for `tools/list` (M2) run only behind explicit opt-in flags (`--probe-native` / `--probe-mcp`) with hard timeouts and process-group/JobObject cleanup.
- The planned MCP probe client never implements `tools/call`, `resources/read`, or `prompts/get`.

### 3. Supply-chain integrity and `local-only` taint isolation
- `instep lock` hashes staged skill trees into deterministic `agent-tree-v1` SHA-256 digests inside a confined `openat` + `O_NOFOLLOW` walk (rejecting symlinks, special files, protected names, control characters, Windows reserved names, and APFS/NTFS case collisions). Lockfiles enforce credential-free source URLs and 40/64-character hex commit SHAs.
- Pinned git skills are fetched into file-locked bare mirrors under `${XDG_CACHE_HOME}/instep/git/` without checking out an untrusted working tree. Subprocesses scrub inherited repo-scoped `GIT_*` variables, disable hooks, fsmonitor, symlinks, submodule recursion, and `ext::` helpers, set non-interactive SSH `BatchMode=yes` by default, run in isolated Unix process groups with bounded timeouts, stream blobs under per-blob (64 MiB) and total-tree (256 MiB) caps, verify every entry before writing, and publish read-only (`0555` directory) store entries and Codex overlays atomically. `instep apply --offline` forbids network access and fails closed when a locked skill is absent from local cache.
- `instep update --review` blocks non-TTY and interactive activation (exit code `2`) until `--approve` is passed whenever `MEDIUM` or higher findings fire across `SEC-001` through `SEC-010`: `disable-model-invocation: true` to `false` flips, new binary/archive/`node_modules` payloads, pipe-to-shell droppers (`curl|sh`, `irm|iex`, `sudo`/`env` wrappers), hidden Unicode bidi/tag characters, new or changed `scripts/`, credential path references, hook/MCP command or `allowed-tools` mutations, git-ref tag repointing, unpinned `@latest` runners or tunnel hosts, and description byte-budget inflation.
- Private `L3` overlays (`local-private`) carry a fail-closed taint flag and are rejected if referenced from tracked layers (`L0`, `L1`, `L2`, `L4`), if `${LOCAL_DIR}` appears in a tracked layer, or if a `local-only` rule targets a repository working tree. Auto-discovered `L5` repo-local manifests must be untracked and gitignored.

### 4. Zero-RCE boundary for paired sync and hosted cloud (M2 and M3)
**Core invariant.** Compromise of a sync relay, Worker, D1 database, R2 bucket, or hosted web dashboard alone cannot enroll a new device, forge a trusted configuration revision, or cause the trusted local CLI to activate new executable configuration.

- Devices verify Ed25519 signatures against a locally pinned signed device roster and enforce monotonic rollback/freeze high-water marks.
- Because a compromised web server controls the JavaScript it serves, the hosted dashboard holds zero execution authority. Remote edits are submitted as proposals and take effect only after a paired device inspects the diff, verifies signatures, and enforces device-local capability approvals.
- Ephemeral VM and cloud-agent grants are single-use, short-lived, pinned to one manifest digest, and hold zero signing authority.

## Explicit out-of-scope threats and honest limits

- **Semantic safety of approved instructions.** Plain Markdown can persuade an agent with terminal permissions to run destructive commands. Static checks surface byte changes and executable constructs; they do not prove arbitrary prose is prompt-injection-proof.
- **Compromised local OS user account or signing device.** An attacker controlling the local user session or an enrolled signing key acts with that user's authority until the device is revoked.
- **Non-locking concurrent external writers on POSIX.** Holding `File::try_lock()` plus keeping the original inode open and re-verifying both descriptor SHA-256 and live `(dev, ino, len, mtime)` narrows the `~/.claude.json` CAS window as tightly as portable safe Rust allows, but POSIX `rename(2)` cannot kernel-atomically block an unrelated non-locking process that renames over the target in the microsecond after final verification.
- **Approved executables.** Once a user explicitly approves a script, hook, or MCP server digest, it executes under the host client's privileges.
- **Availability and metadata on hosted relays.** A compromised cloud relay can delay, withhold, or deny service, mitigated by visible staleness labels and offline fallback to local files and Git.

## Supply-chain hygiene in this repository

- `#![forbid(unsafe_code)]` across the entire Rust workspace.
- Locked dependency resolution (`--locked`), strict `clippy::pedantic -D warnings`, zero `#[allow(...)]` overrides, and `deny.toml` banning wildcard versions, yanked crates, and unknown registries.
- Dependencies are pinned via `Cargo.lock`. Once crates are cached, `cargo test --locked --offline --workspace` makes zero network calls. GitHub Actions checks out with `persist-credentials: false` before running `./scripts/check`.

## Reporting

Report security issues privately to the repository owner without attaching tokens, credentials, or unredacted private configuration files.
