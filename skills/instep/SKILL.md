---
name: instep
description: Inspect, import, update, and sync coding-agent instructions, skills, MCP servers, and agents across harnesses with Instep.
---

# Instep

Use `instep` to keep coding-agent skills, instructions, MCP servers, supporting files, and subagents aligned across Claude Code, Codex, Antigravity, Pi, OpenCode, Copilot CLI, Grok Build, Cursor, Amp CLI, and T3 Code.

Always pass `--json` when calling `instep` from an agent so stdout payloads and stderr errors (`instep.error/v1`) are machine-readable.

## Start every task with `status`

```sh
instep status --json
```

Read `unfinished_tx`, `manifests.configured`, `plan`, `mcp_adoption`, `scan.findings`, and `next_actions`. Follow `next_actions` in priority order instead of guessing.

## Common workflows

1. **First-time adoption on a host with no manifest.**
   ```sh
   instep init --import --json
   instep sync --dry-run --json
   instep sync --json
   ```
   Review `summary.conflicts` from `init --import` before syncing.

2. **Daily reconcile after editing manifests or pulling dotfiles.**
   ```sh
   instep sync --dry-run --json
   instep sync --json
   ```
   Pass `--offline` to forbid git network fetches when verifying against the local cache.

3. **Add or remove a skill, MCP server, file, or agent.**
   ```sh
   instep add skill owner/repo --include my-skill --json
   instep add skill ~/dotfiles/skills --id personal --json
   instep add mcp stripe --url https://mcp.stripe.com --json
   instep add mcp linear --command npx --arg -y --arg @linear/mcp --env-ref LINEAR_API_KEY --json
   instep add file ~/dotfiles/.agents/routing.md ~/.agents/routing.md --json
   instep remove mcp stripe --json
   ```
   Pass `--local` to write a private `L3` entry into `local.toml`. Pass `--no-sync` to edit manifests without reconciling yet.

4. **Adopt existing secret-free MCP servers from installed clients.**
   ```sh
   instep adopt mcp --json
   instep adopt mcp --all --json
   ```

5. **Update pinned git skills safely.**
   ```sh
   instep update --json
   ```
   Never pass `--approve` automatically. When `instep update` exits `2` with `SEC-001` through `SEC-010` findings, show the findings to the user and pass `--approve` only after explicit confirmation.

## Recovery and exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean and converged |
| `1` | Drift or actionable findings from `status`, `scan`, `sync --dry-run`, or `plan` |
| `2` | Invalid input, policy or taint refusal, unowned conflict, or unapproved security diff |
| `3` | Missing input, uncached offline skill, or unverified coverage gaps |
| `4` | Unfinished WAL transaction or concurrent edit. Run `instep sync --resume --json` or `instep rollback <txid> --json` |

## OAuth and secrets

Instep adopts and syncs remote OAuth HTTP MCP servers declared with a clean `url` and no inline credentials. Each client runs its own local OAuth login flow. Instep refuses to open, copy, or store literal secrets, OAuth credential token files, or native client account state. Declare secret headers and environment variables by variable name via `--header-env` and `--env-ref`.
