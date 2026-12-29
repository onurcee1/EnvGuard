# Threat Model — EnvGuard

EnvGuard is an **offline `.env` auditor, Git leak detector, and password-encrypted backup vault**.

---

## Cryptographic Design (`.envguard` Vault `ENVG1`)

| Component | Implementation |
| --- | --- |
| **KDF** | `Argon2id` (`Version::V0x13`, `m = 19,456 KiB`, `t = 2`, `p = 1`, 32-byte key) |
| **Salt** | 16 bytes generated per backup via `OsRng` |
| **Cipher** | `AES-256-GCM` (AEAD) |
| **Nonce** | 12 bytes generated per backup via `OsRng` |
| **File header** | `ENVG1\0\0\0` (8 B) + salt (16 B) + nonce (12 B) + ciphertext & 16-byte GCM tag |
| **Memory hygiene** | Derived key and serialized plaintext wrapped in `zeroize::Zeroizing` |
| **Restore safety** | Rejects absolute paths, `..`, and backslash segments before writing any file |

## What EnvGuard Protects Against

- **Accidental Git leaks:** Flags `.env` files that are tracked in the Git index (`git ls-files`) or unignored in `.gitignore`, and fixes `.gitignore` in 1 click.
- **Accidental secret leakage into templates:** `Generate .env.example` strips live values into safe placeholders.
- **Offline disclosure or tampering of vault backups:** Wrong passwords or 1-bit modifications to salt, nonce, ciphertext, or tag are rejected by GCM authentication.
- **Zip-Slip / path-traversal attacks** during vault restoration.
- **Telemetry / cloud exposure:** Zero outbound HTTP calls, zero third-party servers.

## What EnvGuard Does NOT Protect Against

1. **Weak vault passwords:** Argon2id slows brute force, but a short or common password can still be cracked offline. Use a long unique passphrase (16+ random characters or diceware).
2. **Historical Git commits:** `git ls-files` checks the *current* index only — it does **not** scan prior Git commit history. If a secret was previously committed and later deleted, rotate the credential and purge Git history with `git filter-repo` or BFG.
3. **Compromised host OS / active RAM / swap / screen capture:** EnvGuard runs in user space. Malware, root/admin access, debuggers, OS swap/hibernation files, or pressing **Reveal Values** can expose secrets in plaintext.
4. **Password passed via `--password` CLI flag:** Shell arguments can leak into shell history or process listings (`ps`). Prefer `ENVGUARD_PASSWORD` environment variable.
5. **Restored `.env` files on disk:** Once restored, `.env` files are plain text (required by apps consuming them). Protect your drive with full-disk encryption (BitLocker / FileVault / LUKS).
6. **Non-comprehensive `.gitignore` semantics:** The built-in matcher handles common `.env`, `.env.*`, `**/`, `*`, and negation `!` rules; complex nested `.gitignore` or global Git excludes may differ from Git itself.

## Reporting Issues

See [`../SECURITY.md`](../SECURITY.md) for private disclosure instructions.
