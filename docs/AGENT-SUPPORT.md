# Agent support

Instep reports only what has been verified against documented or tested client versions. Unknown versions default to read-only inspection with explicit `unverified` or `on-disk` labels.

## Shipped M0, M1, and M1.5 coverage

Instep inspects, adopts, and projects user-level client paths (honoring `$CODEX_HOME`, `$PI_CODING_AGENT_DIR`, and `$COPILOT_HOME` when `--home` is not overridden) and supports repository-scoped manifests (`L4` `.agents/manifest.toml` and `L5` gitignored `.agents/manifest.local.toml`) anchored to `--cwd`. Portable `[agents]` definitions project to Claude Code (`~/.claude/agents/<id>.md`), Codex (`$CODEX_HOME/agents/<id>.toml`), and OpenCode (`~/.config/opencode/agents/<id>.md`).

| Client | Reference version | Global instructions | Skills | MCP config and M1 writer | Cross-client checks and quirks | Native CLI probe (M2) |
| --- | --- | --- | --- | --- | --- | --- |
| **Claude Code** | `2.1.358` | `~/.claude/CLAUDE.md` | `~/.claude/skills/*` (preserves `synced/`, `.trash/`, `.staging/`) | `~/.claude.json` (`mcpServers`, streaming allowlist + locked CAS key-slice edit) | Flags missing links from `~/.agents/skills`; detects `CLAUDE.local.md` shadowing `AGENTS.md` in `--cwd` | `claude mcp list`, `claude plugin list` |
| **Codex** | `0.180.0` | `$CODEX_HOME/AGENTS.override.md`, `$CODEX_HOME/AGENTS.md` | `~/.agents/skills`, `$CODEX_HOME/skills` (preserves `.system/`) | `$CODEX_HOME/config.toml` (`[mcp_servers.*]`, `toml_edit`) | Detects and projects `agents/openai.yaml` (`policy.allow_implicit_invocation: false`) on manual-only skills | `codex mcp list --json` |
| **Antigravity (`agy`)** | `1.6.6` | `~/.gemini/GEMINI.md`, `~/.gemini/AGENTS.md` | `~/.agents/skills` and `~/.gemini/config/skills/*` mirror | `~/.gemini/config/mcp_config.json` (`serverUrl`, strict JSON key-slice) | Separates native `~/.agents/skills` loading from optional `~/.gemini/config/skills` mirror gaps (`MissingSkillMirror`) | `agy mcp list`, `agy agents`, `agy plugin list` |
| **Pi** | `1.12.0` | `$PI_CODING_AGENT_DIR/AGENTS.override.md`, `$PI_CODING_AGENT_DIR/AGENTS.md` | `~/.agents/skills`, `$PI_CODING_AGENT_DIR/skills` | `$PI_CODING_AGENT_DIR/mcp.json` (strict JSON key-slice) | Defaults MCP exposure to `codemode`; never evaluates `!cmd` values | `pi mcp list --json` |
| **OpenCode 2** | `2.7.0` | `~/.config/opencode/AGENTS.md` | `~/.agents/skills`, `~/.config/opencode/skills` | `~/.config/opencode/opencode.json[c]` (`mcp.servers`, `jsonc-parser` CST with `{env:VAR}`) | Flags `~/.claude/skills/synced/` inheritance without `OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1` | `opencode debug`, `opencode mcp list` |
| **Copilot CLI** | `1.0.129` | `$COPILOT_HOME/copilot-instructions.md` | `~/.agents/skills`, `$COPILOT_HOME/skills` | `$COPILOT_HOME/mcp-config.json` (`mcpServers`, `jsonc-parser` CST) | Flags `~/.claude/rules/*.md` leaking from `$HOME` (counted in Turn-0 budget only when `--cwd` is `$HOME`) | `copilot skill list --json`, `copilot instruction list --json` |
| **Grok Build** | `2.0.31` | `~/.grok/AGENTS.md` | `~/.agents/skills`, `~/.grok/skills` | `~/.grok/config.toml` (`[mcp_servers.*]` + `[compat.*]`, `toml_edit`) | Flags and projects `[compat.cursor] rules = false` and `[compat.claude] rules = false` to block rule leaks. Planned (`#22`): full `[compat.*]` MCP/hook/skill/agent leak checks, shadowed `~/.grok/skills` warnings, and M2 probe checks for `2.0.31` quirks (`cwd == $HOME` symlink dedup against `~/.claude/CLAUDE.md`, `compat.claude.agents = false` still loading `~/.claude/agents/*.md`) | `grok inspect --json` |
| **Cursor** | `3.37.9` | App User Rules (always recorded `unverified` with `app_managed`) | `~/.cursor/skills` | `~/.cursor/mcp.json` (strict JSON key-slice) | Never treats desktop/cloud User Rules as `0` bytes | Desktop/app state reported separately |
| **Amp CLI** | `2026` | `~/.config/amp/AGENTS.md` | Project/ancestor `.agents/skills` and `.claude/skills`, `~/.config/amp/skills`, `~/.config/agents/skills`, `~/.agents/skills`, `~/.claude/skills` | `~/.config/amp/settings.json[c]` (`"amp.mcpServers"`, `jsonc-parser` CST; protects `secrets.json`) | Warns when discovered skills exceed Amp's 200-skill hosted repo ceiling (`HostedSkillCeiling`). Planned (`#22`): `~/.claude/skills/synced/` inheritance leak detection and surface-aware GUI MCP scoping | Planned vendor publish (`amp clone user-skills`) in M3 |
| **T3 Code** | `2026` | `~/.t3/AGENTS.md` | `~/.agents/skills` and `~/.t3/skills` via underlying providers | `~/.t3/userdata/settings.json` (`mcpServers`, strict JSON key-slice; streaming `disabledSkills`) | Detects provider skill discrepancies (missing Claude/Antigravity links, `disabledSkills`, provider-only skills) and duplicate MCP ownership; skips auto-duplicating MCP into T3 unless explicitly listed | Provider probes in M2 |

Enabled MCP servers emit an explicit `GapReason::ProbeNotRun` gap because Turn-0 MCP schema weight is measured by M2's opt-in read-only probe.

## Planned cloud and remote adapters (M3)

| Environment | Integration mode | Notes |
| --- | --- | --- |
| **Amp Web / Orbs** | Vendor publish (`amp clone user-skills`) and `.agents/{setup,resume}` | Tracks hosted publication state separately from local disk parity. |
| **Cursor Cloud / Codex Cloud / Claude Web / Codespaces / Gantry VMs** | Vendor publish or single-digest ephemeral bootstrap | Reported with explicit publication and verification state, never conflated with local disk parity. |

## Platform verification status

- **macOS (Apple Silicon).** Verified against the full automated test suite, clean-room reconcile/rollback runs, and read-only live host inspection and import.
- **Linux (Fedora x86_64 and Ubuntu CI).** Verified via GitHub Actions (`ubuntu-latest`) and live Fedora workstation builds, tests, and cross-host receipt comparisons.
- **Windows.** Path normalization is implemented in `instep-core`. Native Windows junction/copy handling and Windows CI verification are required before advertising Windows support.
