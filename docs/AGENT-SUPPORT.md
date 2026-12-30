# Agent support

Instep reports only what has been verified against documented or tested harness versions. Unknown versions default to read-only inspection with explicit `unverified` or `on-disk` labels.

## Current M0 inspection coverage

| Harness | Tested reference version | Instructions | Skills | MCP (read-only names) | Cross-harness leaks & quirks checked | Native CLI probe (M2) |
| --- | --- | --- | --- | --- | --- | --- |
| **Claude Code** | `2.1.358` | `~/.claude/CLAUDE.md`, `R/CLAUDE.md`, `R/AGENTS.md` | `~/.claude/skills/*` (preserves `synced/`, `.trash/`, `.staging/`) | `~/.claude.json` (`mcpServers` keys only), `R/.mcp.json` | Detects `CLAUDE.local.md` suppressing `AGENTS.md`; never mutates `~/.claude.json` blindly | `claude mcp list`, `claude plugin list` |
| **Codex** | `0.180.0` | `$CODEX_HOME/AGENTS.md`, `R/AGENTS.md` | `~/.agents/skills`, `R/.agents/skills` (preserves `skills/.system`) | `$CODEX_HOME/config.toml` (`[mcp_servers.*]` headers only) | Detects manual-only skills missing `agents/openai.yaml`; preserves `[hooks.state]` | `codex mcp list --json` *(opt-in `debug prompt-input`)* |
| **Antigravity (`agy`)** | `1.6.6` | `~/.gemini/GEMINI.md`, `~/.gemini/AGENTS.md` | `~/.gemini/config/skills/*`, `~/.agents/skills` | `~/.gemini/config/mcp_config.json`, `R/.agents/mcp_config.json` | Tracks `serverUrl` / literal URL constraints; checks missing global links | `agy mcp list`, `agy agents`, `agy plugin list` |
| **Pi** | `1.12.0` | `$PI_CODING_AGENT_DIR/AGENTS.md` | `~/.agents/skills`, `$PI_CODING_AGENT_DIR/skills` | `$PI_CODING_AGENT_DIR/mcp.json`, `R/.pi/mcp.json` | Models `exposure: "codemode"`; never evaluates `!cmd` values | `pi mcp list --json`, `DefaultResourceLoader` |
| **OpenCode 2** | `2.7.0` | `~/.config/opencode/AGENTS.md` | `~/.config/opencode/skills`, `~/.agents/skills` | `~/.config/opencode/opencode.json[c]` (`mcp.servers` + legacy `mcp`) | Flags `~/.claude/skills` inheritance without `OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1` | `opencode debug {paths,config,agents}`, `opencode mcp list` |
| **Copilot CLI** | `1.0.129` | `~/.copilot/copilot-instructions.md` | `~/.copilot/skills`, `~/.agents/skills` | `~/.copilot/mcp-config.json`, `R/.mcp.json` | Flags `.claude/rules/*.md` leaking from `$HOME` as repository instructions | `copilot skill list --json`, `copilot instruction list --json` |
| **Grok Build** | `2.0.31` | `~/.grok/AGENTS.md` (with `compat.claude` check) | `~/.grok/skills`, `~/.agents/skills` | `~/.grok/config.toml` (`[mcp_servers.*]`) | Flags `~/.cursor/rules/*.mdc` or `~/.claude/rules/*.md` compatibility leaks and double-loaded instructions | `grok inspect --json` |
| **Cursor** | `3.37.9` | App User Rules (marked `unverified` from disk alone) | `~/.cursor/skills`, `~/.agents/skills` | `~/.cursor/mcp.json`, `R/.cursor/mcp.json` | Distinguishes local desktop skills from cloud-synced directories | Desktop/app state reported separately |

## Planned adapters (M1–M3)

| Harness / environment | Integration mode | Notes |
| --- | --- | --- |
| **Amp CLI & Web / Orbs** | Disk + native publish (`amp clone user-skills`) + `.agents/{setup,resume}` | Tracks 11-level skill precedence and enforces Amp's 200-skill hosted repo ceiling. |
| **T3 Code** | Environment adapter (`~/.t3/userdata/settings.json`, `t3.json`) | Resolves provider-specific skill discovery discrepancies (such as Antigravity) and avoids duplicating MCPs across T3 and providers. |
| **Cursor Cloud / Codex Cloud / Claude Web / Codespaces / Gantry VMs** | Vendor publish or single-digest ephemeral bootstrap | Reported with explicit publication and verification state; never conflated with local disk parity. |

## Platform verification status

- **macOS (Apple Silicon):** Tested locally in M0.
- **Linux (Fedora / Ubuntu):** Tested in CI (`ubuntu-latest`) and cross-host receipts; full live harness testing in M1.
- **Windows:** Designed into path normalization and case-collision checks from M0; native junction/copy testing required on a Windows host before advertising Windows projection support.
