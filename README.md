# EnvGuard

**100% offline Rust `.env` auditor, Git leak detector, `.env.example` generator & AES-256-GCM encrypted vault backup — GUI + CLI in tiny native binaries.**

[![CI](https://github.com/onurcee1/EnvGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/onurcee1/EnvGuard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/onurcee1/EnvGuard?color=10b981)](https://github.com/onurcee1/EnvGuard/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **Zero cloud · zero telemetry · zero accounts · Argon2id + AES-256-GCM · sibling tool to [ClipDeck](https://github.com/onurcee1/ClipDeck).**

---

## Why EnvGuard?

Most developers have dozens of `.env` files scattered across local projects:
- Some are **missing from `.gitignore`** (or already tracked in `git ls-files`) with live API keys or DB credentials.
- `.env.example` files silently **drift out of sync** with `.env`.
- Moving to a new machine usually means copying plain-text `.env` files over USB or chat.

**EnvGuard** scans your dev folders locally, flags exposed secrets & Git risks, fixes `.gitignore` in 1 click, generates clean `.env.example` templates, and packs every selected `.env` into **one authenticated, password-encrypted `.envguard` vault**.

---

## Features

| Area | Details |
| --- | --- |
| **Git Leak Detection** | Detects `.env` files that are `TRACKED!` (`git ls-files`), `UNIGNORED` (`.gitignore` parser supporting negation `!.env.example`), `IGNORED`, or `LOCAL`. |
| **Secret Pattern Shield** | Flags OpenAI (`sk-`), Anthropic (`sk-ant-`), GitHub (`ghp_`/`github_pat_`), AWS (`AKIA`), Google (`AIza`), Stripe, Slack, HuggingFace (`hf_`), Groq (`gsk_`), Telegram bot tokens, JWTs, Private Keys, DB URLs, IBANs, Emails, and sensitive key names (`SECRET`, `PASSWORD`, `TOKEN`, `API_KEY`). Masks values safely by default. |
| **1-Click Fixes** | **`Fix .gitignore`** appends `.env`, `.env.*`, and `!.env.example` cleanly. **`Generate .env.example`** preserves comments/order while replacing live secrets with safe placeholders (`<YOUR_API_KEY>`). |
| **Template Drift Check** | Compares sibling `.env` ↔ `.env.example` and highlights missing keys on both sides. |
| **AES-256-GCM Vault** | Password-based encryption derived via **Argon2id** (`19 MiB`, `t=2`, `p=1`, random 16-byte salt & 12-byte nonce via `OsRng`). Memory is wiped via `zeroize`. Wrong passwords or 1-bit tampering fail cleanly. Path-traversal safe restore. |
| **Desktop GUI + CLI** | Native `eframe` GUI (`EnvGuard`) with System/Light/Dark themes & `EN`/`TR` UI, plus CI-ready `envguard-cli` (exit code `2` on Git exposure). |

---

## Install

### Scoop (One Command — Windows)
Installs both `EnvGuard` (GUI shortcut) and `envguard-cli` into your `PATH`:
```powershell
scoop bucket add onurcee1 https://github.com/onurcee1/scoop-bucket
scoop install onurcee1/envguard
```

### Download Binaries
Grab the latest release from **[Releases](https://github.com/onurcee1/EnvGuard/releases/latest)**:
- **Windows (x64):** `EnvGuard-windows-x64.exe` (GUI) & `envguard-cli-windows-x64.exe` (CLI)
- **Linux (x64):** `EnvGuard-linux-x64` (GUI) & `envguard-cli-linux-x64` (CLI)

*(Windows SmartScreen may prompt on unsigned open-source binaries — click **More info → Run anyway** or verify the release `SHA256`.)*

---

## CLI Usage (`envguard-cli`)

```bash
# Audit all repos under ~/Projects (exits with code 2 if CRITICAL/HIGH exposure found)
envguard-cli scan ~/Projects

# Auto-add .env rules to .gitignore in exposed repos
envguard-cli fix-gitignore ~/Projects

# Generate a sanitized .env.example from a real .env
envguard-cli example ~/Projects/myapp/.env

# Encrypt all .env files into one AES-256-GCM vault (keep password out of shell history)
ENVGUARD_PASSWORD="strong-passphrase-here" envguard-cli backup ~/Projects --out env-backup.envguard

# Restore vault safely to a target directory
ENVGUARD_PASSWORD="strong-passphrase-here" envguard-cli restore env-backup.envguard --to ./restored
```

---

## Build from Source

```bash
cargo test --all-targets
cargo build --release --bins
```

On Linux, install GUI dev headers first:
```bash
sudo apt-get install -y libasound2-dev libudev-dev libwayland-dev libx11-dev \
  libxkbcommon-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libssl-dev
```

## Documentation & Security

- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — exact `ENVG1` cryptographic design and explicit non-goals
- [`SECURITY.md`](SECURITY.md) — private vulnerability reporting
- [`CHANGELOG.md`](CHANGELOG.md) — version history
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — local dev checks (`fmt`, `clippy`, `test`)

## License
MIT © [onurcee1](https://github.com/onurcee1)
