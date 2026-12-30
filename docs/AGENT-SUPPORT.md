# Agent support

Instep reports only what has been verified against documented or tested harness versions. Unknown versions default to read-only inspection with explicit `unverified` or `on-disk` labels.

## Current M0 inspection coverage

M0 inspects user-level (global) harness configuration paths—honoring `$CODEX_HOME`, `$PI_CODING_AGENT_DIR`, and `$COPILOT_HOME` when `--home` is not overridden—plus the repository-level `CLAUDE.local.md` / `AGENTS.md` shadow check in `--cwd`. Full repository-scope discovery (`R/.mcp.json`, `R/.agents/skills`, `R/CLAUDE.md`, `R/AGENTS.md`, `R/.pi/mcp.json`, `R/.cursor/mcp.json`) ships in M1.

| Harness | Reference version | Global instructions (M0) | Skills (M0) | Global MCP names (M0, read-only) | Cross-harness leaks & quirks checked (M0) | Native CLI probe (M2) |
| --- | --- | --- | --- | --- | --- | --- |
| **Claude Code** | `2.1.358` | `~/.claude/CLAUDE.md` | `~/.claude/skills/*` (preserves `synced/`, `.trash/`, `.staging/`) | `~/.claude.json` (`mcpServers` names/transport via streaming allowlist) | Flags missing links from `~/.agents/skills`; detects `CLAUDE.local.md` shadowing `AGENTS.md` in `--cwd` | `claude mcp list`, `claude plugin list` |
| **Codex** | `0.180.0` | `$CODEX_HOME/AGENTS.override.md`, `$CODEX_HOME/AGENTS.md` | `~/.agents/skills`, `$CODEX_HOME/skills` (preserves `.system/`) | `$CODEX_HOME/config.toml` (`[mcp_servers.*]`) | Detects manual-only skills missing `agents/openai.yaml` (`policy.allow_implicit_invocation: false`) | `codex mcp list --json` *(opt-in `debug prompt-input`)* |
| **Antigravity (`agy`)** | `1.6.6` | `~/.gemini/GEMINI.md`, `~/.gemini/AGENTS.md` | `~/.agents/skills` + `~/.gemini/config/skills/*` mirror | `~/.gemini/config/mcp_config.json` | Separates native `~/.agents/skills` loading from optional `~/.gemini/config/skills` mirror gaps (`MissingSkillMirror`) | `agy mcp list`, `agy agents`, `agy plugin list` |
| **Pi** | `1.12.0` | `$PI_CODING_AGENT_DIR/AGENTS.override.md`, `$PI_CODING_AGENT_DIR/AGENTS.md` | `~/.agents/skills`, `$PI_CODING_AGENT_DIR/skills` | `$PI_CODING_AGENT_DIR/mcp.json` | Defaults MCP exposure to `codemode`; never evaluates `!cmd` values | `pi mcp list --json`, `DefaultResourceLoader` |
| **OpenCode 2** | `2.7.0` | `~/.config/opencode/AGENTS.md` | `~/.agents/skills`, `~/.config/opencode/skills` | `~/.config/opencode/opencode.json` or `opencode.jsonc` (`mcp.servers` + legacy `mcp`) | Flags `~/.claude/skills/synced/` inheritance without `OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1` | `opencode debug {paths,config,agents}`, `opencode mcp list` |
| **Copilot CLI** | `1.0.129` | `$COPILOT_HOME/copilot-instructions.md` | `~/.agents/skills`, `$COPILOT_HOME/skills` | `$COPILOT_HOME/mcp-config.json` | Flags `~/.claude/rules/*.md` leaking from `$HOME` (counted in Turn-0 budget only when `--cwd` is `$HOME`) | `copilot skill list --json`, `copilot instruction list --json` |
| **Grok Build** | `2.0.31` | `~/.grok/AGENTS.md` | `~/.agents/skills`, `~/.grok/skills` | `~/.grok/config.toml` (`[mcp_servers.*]`) | Flags `~/.cursor/rules/*.mdc` and `~/.claude/rules/*.md` leaks unless disabled under `[compat.*]` | `grok inspect --json` |
| **Cursor** | `3.37.9` | App User Rules (always recorded `unverified` with `app_managed`) | `~/.cursor/skills` | `~/.cursor/mcp.json` | Never treats desktop/cloud User Rules as `0` bytes | Desktop/app state reported separately |

Enabled MCP servers in M0 always emit an explicit `GapReason::ProbeNotRun` gap because Turn-0 MCP schema weight is not measured until M2's opt-in read-only probe lands.

## Planned adapters (M1–M3)

| Harness / environment | Integration mode | Notes |
| --- | --- | --- |
| **Amp CLI & Web / Orbs** | Disk + native publish (`amp clone user-skills`) + `.agents/{setup,resume}` | Tracks 11-level skill precedence and enforces Amp's 200-skill hosted repo ceiling. |
| **T3 Code** | Environment adapter (`~/.t3/userdata/settings.json`, `t3.json`) | Resolves provider-specific skill discovery discrepancies (such as Antigravity) and avoids duplicating MCPs across T3 and providers. |
| **Cursor Cloud / Codex Cloud / Claude Web / Codespaces / Gantry VMs** | Vendor publish or single-digest ephemeral bootstrap | Reported with explicit publication and verification state; never conflated with local disk parity. |

## Platform verification status

- **macOS (Apple Silicon):** Verified against synthetic fixtures and live host inspection in M0.
- **Linux (Fedora x86_64 & Ubuntu CI):** Verified via GitHub Actions (`ubuntu-latest`) and live macOS-to-Linux cross-host receipt diff in M0; full projection verification in M1.
- **Windows:** Path normalization designed from M0; native junction/copy and Windows runner testing required before advertising Windows support.
