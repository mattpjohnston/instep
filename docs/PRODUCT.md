# Product

You bounce between CLI coding agents, Amp, and Grok Build across a laptop and a Linux workstation. You add a skill to your shared folder, disable a rule in one client, and wire a terminal-only MCP server on the desktop. A week later, one client silently lacks nine of your skills, another inherits a third client's rules or terminal-only MCPs behind your back, six manual-only skills lack Codex's separate opt-out sidecar, and both machines have quietly drifted apart.

Instep answers one question before you spend a single prompt:

> **What effective configuration did each coding agent across my machines actually see, what does it carry before Turn 0, and where have my hosts drifted apart?**

## Core promise

1. **Zero-config, strictly read-only verification on first run.** `instep doctor`, `instep scan` (`inspect`), `instep why`, `instep budget`, `instep diff`, and stdout `instep receipt`/`schema` work against an existing setup with no manifest, no account, no daemon, no network calls, and zero filesystem writes.
2. **Graded evidence, never guesswork.** Every entry is marked **reported** (native client runtime probe, M2), **on-disk** (filesystem discovery only), **missing**, or **unverified** (with an explicit `gap_reason`). A file or symlink on disk is never reported as proof that a client loaded it.
3. **Cross-machine receipts without cloud accounts.** `instep diff` compares `$HOME`-normalized `instep.receipt/v1` snapshots across hosts, separating expected platform/installation differences, unexpected drift, and unverified coverage gaps. Direct `pair-transport` (`iroh`) peer receipt diffing builds on this receipt format in M2 without requiring a hosted server or web dashboard.
4. **Secret isolation by construction.** Instep refuses to open, traverse, or overwrite protected credential stores or mixed native account state (`.claude.json` outside streaming `mcpServers` allowlist parsing).

## Explicit non-goals

- **No config writer, manifest manager, or skill package manager.** Instep never mutates harness configs, installs skills, or manages lockfiles. Use dedicated tools (`chezmoi`, `skills`, `Skillshare`, `APM`, `agnix`) for authoring and installation.
- **No model, effort, or billing router.** Native client configs remain the sole owners of default models, reasoning effort, permissions, sandbox settings, and authentication.
- **No hosted cloud, account, or local web dashboard.** Every CLI command runs offline against local files and direct peer receipts.
- **No credential reading or syncing.** Secrets, OAuth tokens, and API keys never enter reports or receipts.
- **No syntax LSP or LLM ablation runner.** Instep composes via `--json` with authoring linters and behavioral eval runners rather than duplicating them.
- **No session orchestration or quota accounting.** Running sessions belongs to orchestrators. Provider allowance tracking belongs to quota meters.

## Adjacent tools

| Tool | What it owns | How Instep relates |
| --- | --- | --- |
| `skills`, `Skillshare`, `APM`, `chezmoi` | Package installation, lockfiles, and dotfile/config projection | Instep verifies the effective result read-only across harnesses without competing to write configs. |
| `agnix` | Static authoring lint rules and editor LSP | Complementary authoring linter; Instep focuses on cross-client discovery, leaks, runtime identity, and host-to-host drift. |
| Passdown | Verified, code-pinned repository memory via hooks | Planned M2 runtime probes can observe registered hooks alongside static `AGENTS.md` weight. |
| OAP | Supervising and resuming live agent runs | May record an `instep.receipt/v1` snapshot or digest alongside a run to reproduce the pre-run environment. |
| Pace | Provider allowance burn and token spend | Instep reports Turn-0 startup context estimates, never mixing them with quota or billing. |

## Quality and honesty bar

- Distinguish **measured** readings, **estimated** proxies (`~` prefix with stated tokenizer), and **unverified** gaps (`?` with `gap_reason`).
- Never claim support for a client version or operating system without a passing fixture or real entry-point check in [AGENT-SUPPORT.md](AGENT-SUPPORT.md).
- Never claim `on-disk` files prove runtime loading.
