## What and why

<!-- One or two sentences. The PR title is a Conventional Commit and becomes a release note. -->

## Checklist

- [ ] Tests written first; every new error path has a test
- [ ] `cargo fmt`, `cargo clippy -D warnings`, `cargo test` pass
- [ ] No file upload, no execution of scanned files, no move/delete
- [ ] No error swallowed (see `docs/error-policy.md`); new errors classified as gap or system error
- [ ] Verdict rules changed? `docs/verdict-rules.md`, `rules.rs` and `RULES_VERSION` updated
- [ ] No malware samples and no API keys in the diff
- [ ] UI strings in both `en.json` and `pt-BR.json`
