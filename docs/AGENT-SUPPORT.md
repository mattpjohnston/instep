# Agent support

Instep reports only what has been verified against documented or tested client versions. Unknown versions default to read-only inspection with explicit `unverified` or `on-disk` labels.

## Shipped read-only coverage

Instep inspects user-level client paths read-only (honoring `$CODEX_HOME`, `$PI_CODING_AGENT_DIR`, and `$COPILOT_HOME` when `--home` is not overridden) and checks project-level files anchored to `--cwd`.

| Client | Reference version | Global instructions | Skills | MCP config (read-only allowlist) | Cross-client checks and quirks | Planned native probe (M2) |
| --- | --- | --- | --- | --- | --- | --- |
| **Claude Code** | `2.1.358` | `~/.claude/CLAUDE.md` | `~/.claude/skills/*` (ignores `synced/`, `.trash/`, `.staging/`) | `~/.claude.json` (`mcpServers`, streaming allowlist) | Flags missing links from `~/.agents/skills`; detects `CLAUDE.local.md` shadowing `AGENTS.md` in `--cwd` | `claude mcp list`, `InstructionsLoaded` |
| **Codex** | `0.180.0` | `$CODEX_HOME/AGENTS.override.md`, `$CODEX_HOME/AGENTS.md` | `~/.agents/skills`, `$CODEX_HOME/skills` (ignores `.system/`) | `$CODEX_HOME/config.toml` (`[mcp_servers.*]`) | Flags manual-only skills lacking `agents/openai.yaml` (`policy.allow_implicit_invocation: false`) | `codex app-server` (`skills/list`, `hooks/list`, `mcpServerStatus/list`) |
| **Antigravity (`agy`)** | `1.6.6` | `~/.gemini/GEMINI.md`, `~/.gemini/AGENTS.md` | `~/.agents/skills` and `~/.gemini/config/skills/*` mirror | `~/.gemini/config/mcp_config.json` (`serverUrl`) | Separates native `~/.agents/skills` loading from optional `~/.gemini/config/skills` mirror gaps (`MissingSkillMirror`) | `agy mcp list`, `agy agents`, `agy plugin list` |
| **Pi** | `1.12.0` | `$PI_CODING_AGENT_DIR/AGENTS.override.md`, `$PI_CODING_AGENT_DIR/AGENTS.md` | `~/.agents/skills`, `$PI_CODING_AGENT_DIR/skills` | `$PI_CODING_AGENT_DIR/mcp.json` | Defaults MCP exposure to `codemode`; never evaluates `!cmd` values | `pi mcp list --json` |
| **OpenCode 2** | `2.7.0` | `~/.config/opencode/AGENTS.md` | `~/.agents/skills`, `~/.config/opencode/skills` | `~/.config/opencode/opencode.json[c]` (`mcp.servers` or legacy) | Flags `~/.claude/skills/synced/` inheritance without `OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1` | `opencode debug`, `opencode mcp list` |
| **Copilot CLI** | `1.0.129` | `$COPILOT_HOME/copilot-instructions.md` | `~/.agents/skills`, `$COPILOT_HOME/skills` | `$COPILOT_HOME/mcp-config.json` (`mcpServers`) | Flags `~/.claude/rules/*.md` leaking from `$HOME` (counted in Turn-0 budget only when `--cwd` is `$HOME`) | `copilot skill list --json`, `copilot instruction list --json` |
| **Grok Build** | `2.0.31` | `~/.grok/AGENTS.md` | `~/.agents/skills`, `~/.grok/skills` | `~/.grok/config.toml` (`[mcp_servers.*]` + `[compat.*]`) | Flags Cursor/Claude rule leaks unless `[compat.cursor]` / `[compat.claude]` `rules = false`. Planned (`#22`): full `[compat.*]` MCP/hook/skill/agent leak checks, shadowed `~/.grok/skills` warnings, and M2 probe checks for `2.0.31` quirks | `grok inspect --json` |
| **Cursor** | `3.37.9` | App User Rules (always recorded `unverified` with `app_managed`) | `~/.cursor/skills` | `~/.cursor/mcp.json` | Never treats desktop/cloud User Rules as `0` bytes | Desktop/app state reported separately |
| **Amp CLI** | `2026` | `~/.config/amp/AGENTS.md` | Project/ancestor `.agents/skills` and `.claude/skills`, `~/.config/amp/skills`, `~/.config/agents/skills`, `~/.agents/skills`, `~/.claude/skills` | `~/.config/amp/settings.json[c]` (`"amp.mcpServers"`; protects `secrets.json`) | Warns when discovered skills exceed Amp's 200-skill hosted repo ceiling (`HostedSkillCeiling`). Planned (`#22`): `~/.claude/skills/synced/` inheritance leak detection | Planned M2 probe |
| **T3 Code** | `2026` | `~/.t3/AGENTS.md` | `~/.agents/skills` and `~/.t3/skills` via underlying providers | `~/.t3/userdata/settings.json` (`mcpServers` + streaming `disabledSkills`) | Detects provider skill discrepancies (missing Claude/Antigravity links, `disabledSkills`, provider-only skills) and duplicate MCP ownership | Provider probes in M2 |

Enabled MCP servers emit an explicit `GapReason::ProbeNotRun` gap because Turn-0 MCP schema weight is measured by M2's opt-in read-only probe.

## Platform verification status

- **macOS (Apple Silicon).** Verified against the full automated test suite and read-only live host inspection.
- **Linux (Fedora x86_64 and Ubuntu CI).** Verified via GitHub Actions (`ubuntu-latest`) and local Linux workstation builds, tests, and cross-host receipt comparisons.
- **Windows.** Path normalization is implemented in `instep-core`. Native Windows CI verification is required before advertising Windows support.
