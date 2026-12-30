# Product

You use three coding agents on a laptop and a Linux workstation. You add a skill to your shared folder, disable a rule in one harness, and wire an MCP server on the desktop. A week later, one harness silently lacks nine of your skills, another loads a third client's rule file behind your back, six manual-only skills lack Codex's separate opt-out sidecar, and both machines have quietly drifted apart.

Instep answers one question before you spend a single prompt:

> **Did every coding agent across my machines actually get what I meant to give it, what does it carry before Turn 0, and is the next change safe to apply?**

## Core promise

1. **Zero-config diagnosis on first run.** `instep scan`, `instep why`, `instep budget`, and stdout `instep receipt` work against an existing setup with no manifest, no account, no daemon, no network calls, and zero filesystem writes (passing `--out <path>` writes only the requested file).
2. **Graded evidence, never guesswork.** Every entry is marked **reported** (native harness probe, M2), **on-disk** (filesystem discovery only), **missing**, or **unverified** (with an explicit `gap_reason`). A symlink on disk is never reported as proof that a harness loaded it.
3. **Cross-machine receipts without mandatory cloud infrastructure.** In M0, `instep diff` compares `$HOME`-normalized `instep.receipt/v1` snapshots across hosts, separating expected platform/installation differences, unexpected drift, and unverified coverage gaps. Intended overlay classification (M1) and probe-derived auth-delta separation (M2) build on the same receipt seam.
4. **Reversible layered projection (M1+).** Starting in M1, Instep reconciles additive layers (`base → platform → profile/role/host → local-private → repo → repo-local`) while preserving comments, unrelated keys, credentials, model pins, and native trust decisions.
5. **Free local core, optional hosted cloud (M2–M3).** Every CLI command, all local harness adapters, Git sync, SSH/Tailscale pairing, local dashboard, and a self-hostable sync Worker stay free and open source forever. Optional paid Personal and Team cloud tiers provide zero-ops managed sync, always-on fleet visibility, ephemeral cloud-agent bootstrap, and org approval workflows without ever gaining authority to execute unapproved code on a device.

## Explicit non-goals

- **No model, effort, or billing router.** Native harness configs remain the sole owners of default models, reasoning effort, permissions, sandbox settings, and authentication.
- **No mandatory account, daemon, or cloud service.** If any hosted service vanished tonight, every CLI command would still run offline against local files and Git.
- **No credential syncing.** Secrets, OAuth tokens, and API keys never enter manifests, lockfiles, receipts, or sync bundles. Only environment-variable names or secret-manager references are declared.
- **No syntax LSP or LLM ablation runner.** Instep composes via `--json` with authoring linters (such as `agnix`) and behavioral ablation runners (such as `caliper`) rather than duplicating them.
- **No "safe" verdict on arbitrary Markdown.** Static diffs prove byte integrity and surface executable payloads, hooks, and trigger flips; they cannot certify natural-language instructions against prompt injection.
- **No session orchestration or quota accounting.** Running sessions belongs to orchestrators; provider allowance tracking belongs to quota meters.

## Adjacent tools

| Tool | What it owns | How Instep relates |
| --- | --- | --- |
| `vercel-labs/skills`, `@sentry/dotagents` | Package installation and two-scope skill/MCP management | Instep inspects setups produced by any installer on day 1 (M0) and adds lockfile verification, multi-layer composition, and supply-chain update diffs (M1+). |
| `agnix` | Static authoring lint rules and editor LSP | Optional downstream check; Instep focuses on runtime discovery, cross-harness leaks, and supply-chain diffs. |
| `caliper` | With-vs-without LLM skill ablation runs | Instep's `budget --json` attributes Turn-0 weight per harness in M0 and will add per-skill weight ranking (M1/M2) to target expensive ablation runs. |
| Passdown | Verified, code-pinned repository lessons via hooks | Planned M1 hook verification will check Passdown hook registration and highlight bloated static `AGENTS.md` setups. |
| Gantry | Isolated Linux, Windows, and macOS VM leases | Planned optional ephemeral clean-room target (M3/M4) for verifying skills and untrusted MCP servers; never required. |
| OAP | Supervising and resuming live agent runs | May record an `instep.receipt/v1` digest on a run so humans can reproduce the exact pre-run environment. |
| Pace | Provider allowance burn against time | Instep reports Turn-0 startup context tokens and bytes; never mixes them with quota or spend. |

## Quality and honesty bar

- Distinguish **measured** readings, **estimated** proxies (`~` prefix with stated tokenizer), and **unverified** gaps (`?` with `gap_reason`).
- Never claim support for a harness version or operating system without a passing fixture or real entry-point check in [AGENT-SUPPORT.md](AGENT-SUPPORT.md).
- Every write path previews exact changes, verifies preconditions before swapping, and recovers cleanly after interruption.
