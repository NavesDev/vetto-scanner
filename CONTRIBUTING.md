# Contributing

Thanks for helping. Read [CLAUDE.md](CLAUDE.md) first: its "Fixed rules" apply to every change.

## Setup

- Rust stable (see `rust-toolchain.toml`), with `clippy` and `rustfmt`.
- Node.js 22+ (for the UI, once it exists).
- Windows 10 or 11 for engine tests.

## Workflow

1. Branch from `dev`: `feat/<topic>` or `fix/<topic>`.
2. **Test first.** Write the failing test, then the code. Every error path needs its own test.
3. Run before pushing:
   ```powershell
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
4. Open a PR into `dev`. Use a Conventional Commit title (`feat: …`, `fix: …`); it becomes a release note.

## What a PR must not contain

- Malware samples, real or "defanged". Use recorded VirusTotal JSON in `tests/fixtures/virustotal/` and EICAR generated at test time.
- A VirusTotal key, in code, tests, fixtures or CI logs.
- A code path that uploads a file, executes a scanned file, or moves/deletes it.
- Error handling that hides a failure (see [docs/error-policy.md](docs/error-policy.md)).

## Changing verdict rules

Edit both [docs/verdict-rules.md](docs/verdict-rules.md) and `crates/vetto-core/src/verdict/rules.rs`, bump `RULES_VERSION`, and update the calibration tests. Explain in the PR which real cases motivated the change.
