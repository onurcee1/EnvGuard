# Security Policy

## Supported Versions

| Version | Supported |
| --- | :---: |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for cryptographic issues, path-traversal bugs, secret-detection bypasses, or `.gitignore` matching defects.

Report privately via **GitHub Security Advisories**:
1. Open the [Security tab](https://github.com/onurcee1/EnvGuard/security/advisories) of this repository.
2. Click **Report a vulnerability**.
3. Provide reproduction steps, OS/version, and minimal **synthetic** `.env` test data (never submit real keys, tokens, or vault passwords).

## Scope & Cryptographic Design

Please review [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for explicit encryption parameters (`Argon2id` + `AES-256-GCM`) and known non-goals.
