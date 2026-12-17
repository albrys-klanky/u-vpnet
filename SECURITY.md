# Security Policy

## Reporting a Vulnerability

**Please do not open a public GitHub issue for suspected security vulnerabilities.**

Please report vulnerabilities privately using GitHub **Private Vulnerability Reporting** in the **Security** tab of `albrys-klanky/u-vpnet` (*Security → Advisories → Report a vulnerability*).

## Scope

- **In scope (`u-vpnet`):**
  - SSH/SFTP host key pinning (`internal/sshclient`) and remote execution (`internal/ops`)
  - State file encryption at rest (`Argon2id + AES-256-GCM`), atomic `0600` persistence, and secret redaction
  - AWG 3.1 configuration compiler (`internal/compiler/usingbox`) and validator (`internal/validator`)
  - Binary artifact verification (`internal/binary`, `SHA256SUMS` enforcement)
  - Cloudflare WARP API client (`internal/warp`)
  - CI/release workflows and provenance attestations
- **Out of scope (upstream proxy engine):**
  - Vulnerabilities in `albrys-klanky/u-sing-box` or `albrys-klanky/u-wireguard-go` should be reported directly in their respective repositories.

## Sensitive Data Hygiene

Never include real WireGuard/AmneziaWG private keys, `header_protection_key`, `pre_shared_key`, Cloudflare WARP credentials (`token` / `account_id`), `network.json` files, SSH private keys, or GitHub tokens in issues, pull requests, logs, or diffs.
