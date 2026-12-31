# Product

You bounce between CLI coding agents, Amp, and Grok Build across a laptop and a Linux workstation. You add a skill to your shared folder, disable a rule in one client, and wire a terminal-only MCP server on the desktop. A week later, one client silently lacks nine of your skills, another inherits a third client's rules, hooks, or terminal-only MCPs behind your back, six manual-only skills lack Codex's separate opt-out sidecar, and both machines have quietly drifted apart.

Instep answers one question before you spend a single prompt:

> **Did every coding agent across my machines actually get what I meant to give it, what does it carry before Turn 0, and is the next change safe to apply?**

## Core promise

1. **Zero-config diagnosis and import on first run.** `instep status`, `instep scan`, `instep why`, `instep budget`, and stdout `instep receipt` work against an existing setup with no manifest, no account, no daemon, no network calls, and zero filesystem writes. `instep init --import` reads `.skill-lock.json`, git symlinks, supporting docs, agent definitions, and client MCP configs read-only to emit starter `profile.toml` (`L0`), `local.toml` (`L3`), and (when upstream skills are present) starter `instep.lock` without modifying client files.
2. **Graded evidence, never guesswork.** Every entry is marked **reported** (native client probe, M2), **on-disk** (filesystem discovery only), **missing**, or **unverified** (with an explicit `gap_reason`). A symlink on disk is never reported as proof that a client loaded it.
3. **Cross-machine receipts without mandatory cloud infrastructure.** `instep diff` compares `$HOME`-normalized `instep.receipt/v1` snapshots across hosts, separating expected platform/installation differences, unexpected drift, and unverified coverage gaps. Probe-derived auth-delta separation builds on this receipt format in M2.
4. **Agent-first reversible projection and supply-chain review.** Instep reconciles six additive layers (`base`, `platform`, `profile`, `local-private`, `repo`, `repo-local`) covering instructions, local and pinned git skills, supporting `[[files]]`, portable `[agents]`, and secret-free MCP servers via `status`, `sync` (`--dry-run`, `--resume`, `--offline`), `adopt mcp`, `add`, `remove`, `update`, and `rollback`, plus a bundled first-party `skills/instep/SKILL.md` (`instep skill install`). Comments, unrelated keys, credentials, model pins, and native trust decisions stay untouched. Remote OAuth HTTP MCP servers with clean URLs are adopted and synced while each client handles its own local OAuth login. `instep lock`, `instep add skill`, and `instep update` pin canonical `agent-tree-v1` digests and block risky upstream changes (`SEC-001` through `SEC-010`) until approved.
5. **Free local core, optional hosted cloud (M2 and M3).** Every CLI command, all local client adapters, Git sync, SSH/Tailscale pairing, local dashboard, and a self-hostable sync Worker stay free and open source. Optional paid Personal and Team cloud tiers provide managed sync, always-on fleet visibility, ephemeral cloud-agent bootstrap, and org approval workflows without gaining authority to execute unapproved code on a device.

## Explicit non-goals

- **No model, effort, or billing router.** Native client configs remain the sole owners of default models, reasoning effort, permissions, sandbox settings, and authentication.
- **No mandatory account, daemon, or cloud service.** If any hosted service vanished tonight, every CLI command would still run offline against local files and Git.
- **No credential syncing.** Secrets, OAuth tokens, and API keys never enter manifests, lockfiles, plans, journals, receipts, or sync bundles. Only environment-variable names are declared.
- **No syntax LSP or LLM ablation runner.** Instep composes via `--json` with authoring linters (such as `agnix`) and behavioral ablation runners (such as `caliper`) rather than duplicating them.
- **No "safe" verdict on arbitrary Markdown.** Static diffs prove byte integrity and surface executable payloads, hooks, and trigger flips. They do not certify natural-language instructions against prompt injection.
- **No session orchestration or quota accounting.** Running sessions belongs to orchestrators. Provider allowance tracking belongs to quota meters.

## Adjacent tools

| Tool | What it owns | How Instep relates |
| --- | --- | --- |
| `vercel-labs/skills`, `@sentry/dotagents` | Package installation and two-scope skill/MCP management | Instep inspects and imports setups produced by any installer, adding six-layer composition, comment-preserving WAL projection, lockfile verification, and supply-chain update diffs. |
| `agnix` | Static authoring lint rules and editor LSP | Optional downstream check; Instep focuses on runtime discovery, cross-client leaks, and supply-chain diffs. |
| `caliper` | With-vs-without LLM skill ablation runs | Instep's `budget --json` attributes Turn-0 weight per client to help target expensive ablation runs. |
| Passdown | Verified, code-pinned repository lessons via hooks | Planned M2 hook inspection will verify Passdown hook registration alongside static `AGENTS.md` weight. |
| Gantry | Isolated Linux, Windows, and macOS VM leases | Planned optional ephemeral clean-room target (M3/M4) for verifying skills and untrusted MCP servers, never required. |
| OAP | Supervising and resuming live agent runs | May record an `instep.receipt/v1` digest on a run so humans can reproduce the exact pre-run environment. |
| Pace | Provider allowance burn against time | Instep reports Turn-0 startup context tokens and bytes, never mixing them with quota or spend. |

## Quality and honesty bar

- Distinguish **measured** readings, **estimated** proxies (`~` prefix with stated tokenizer), and **unverified** gaps (`?` with `gap_reason`).
- Never claim support for a client version or operating system without a passing fixture or real entry-point check in [AGENT-SUPPORT.md](AGENT-SUPPORT.md).
- Every write path previews exact changes, verifies preconditions before swapping, and recovers cleanly after interruption.
