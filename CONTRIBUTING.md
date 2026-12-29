# Contributing to EnvGuard

Contributions, secret-pattern tests, `.gitignore` edge cases, and UX improvements are welcome.

## Development Setup

1. Install stable Rust (`rustup`).
2. On Linux, install GUI dev headers:
   ```bash
   sudo apt-get install -y libasound2-dev libudev-dev libwayland-dev libx11-dev \
     libxkbcommon-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libssl-dev
   ```

## Checks Required Before Opening a PR

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## Guidelines

- Keep EnvGuard **100% offline** — zero network requests, zero telemetry.
- Never change vault header magic/version or Argon2id parameters without maintaining decryption compatibility for legacy `ENVG1` vaults.
- Always test wrong-password rejection, ciphertext tampering, and path traversal for vault changes.
- Use synthetic secret patterns in tests; never commit real credentials.
- Follow Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`).

## Security Bugs

See [`SECURITY.md`](SECURITY.md) — do not file security bugs as public issues.
