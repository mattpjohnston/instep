---
name: verify-instep
description: Verify Instep end-to-end against synthetic multi-harness fixtures and live read-only host discovery without mutating any user config.
---

# Verify Instep

1. Run `./scripts/check` to confirm formatting, strict clippy pedantic, external tests, schema sync, and shellcheck pass.
2. Exercise the compiled binary against a synthetic fixture directory (never mutating `$HOME`):
   - `cargo run --quiet -p instep-cli -- --help`
   - `cargo run --quiet -p instep-cli -- scan --json` (read-only against the current host)
   - `cargo run --quiet -p instep-cli -- budget --json`
   - `cargo run --quiet -p instep-cli -- receipt --out /tmp/instep-verify.json` (or `$TMPDIR`) and verify zero raw home usernames or secret keys appear in the output.
3. Confirm exit codes: `0` on a clean fixture, `1` when a missing skill, cross-harness leak, or missing Codex manual-invocation sidecar is introduced, and `2` on invalid flags.
4. Remove any temporary verification receipt when finished.
