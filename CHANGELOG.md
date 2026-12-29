# Changelog

All notable changes to **EnvGuard** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]
### Added
- Governance documentation: `SECURITY.md`, `CONTRIBUTING.md`, `docs/THREAT_MODEL.md`, `CHANGELOG.md`.
- GitHub Issue & PR templates and weekly Dependabot updates (`cargo` + `github-actions`).
- Hardened CI (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`) and per-platform `SHA256SUMS-*.txt` release assets.

## [0.1.0] - 2026-12-29
### Added
- Initial release with shared `envguard` library, native `eframe` GUI (`EnvGuard`), and CI-ready `envguard-cli` binary.
- Recursive `.env` scanner with `.gitignore` rule/negation checking and `git ls-files` tracked-file detection (`CREATE_NO_WINDOW` on Windows).
- Priority-ordered secret detector & value masking (OpenAI, Anthropic, GitHub, AWS, Google, Stripe, Slack, HuggingFace, Groq, Telegram bot tokens, JWT, Private Keys, DB URLs, IBAN, Email, sensitive key names).
- 1-click **`Fix .gitignore`**, **`Generate .env.example`**, and `.env` ↔ `.env.example` drift detection.
- Authenticated encrypted `.envguard` vault backup & path-traversal-safe restore (`Argon2id` `19 MiB / t=2 / p=1`, `AES-256-GCM`, `OsRng`, `zeroize`).
- System/Light/Dark themes, bilingual `EN`/`TR` UI, and Windows native folder/file dialogs (`rfd`).
