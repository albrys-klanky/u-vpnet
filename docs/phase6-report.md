# Phase 6 Report — Hardening, Diagnostics, E2E Acceptance Case & Cross-Platform Builds

## 1. Implemented Components

### 1.1. Optional `network.json` Encryption at Rest (`internal/state/crypto_envelope.go`, `internal/state/store.go`, `internal/cli/state_cmd.go`)
- Envelope encryption using `Argon2id` (`time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32`) + `AES-256-GCM` with envelope parameters bound via AAD.
- Zeroizes derived keys in memory (`zeroBytes`), performs atomic writes (`0600`), securely wipes plaintext `.bak` files on encryption, and transparently decrypts/re-encrypts in `cli.App.loadState()` / `saveState()`.
- Passphrase input via interactive TTY (`golang.org/x/term.ReadPassword`) or environment variable `UVPNET_STATE_PASSPHRASE` (never passed as a CLI flag).
- Commands `u-vpnet state encrypt` and `u-vpnet state decrypt`, plus unit tests covering round-trip, wrong passphrase, tampered ciphertext detection, and excessive Argon2id parameter rejection (`crypto_envelope_test.go`).

### 1.2. Diagnostics (`internal/ops/doctor.go`, `internal/ops/doctor_test.go`, `internal/cli/doctor.go`)
- Command `u-vpnet doctor [--server <id>] [--offline]` (alias `diagnose`):
  - Verifies all local `network.json` invariants and server configuration compilation.
  - Runs live pinned-SSH checks: OS/architecture (Ubuntu LTS `x86_64`), `u-sing-box` binary, systemd service status, listening inbound UDP ports (`ss -uln`), config drift (`DiffProxy`), WARP endpoint reachability, and `/var/run/reboot-required`.

### 1.3. End-to-End Acceptance Case (`internal/cli/e2e_acceptance_test.go`)
- Full end-to-end test of `RU-VPS (awg31 + client_only RU-WARP + 2 server_links) -> NL-VPS (plain + NL-WARP)` using two independent mock SSH/SFTP servers and a mock Cloudflare WARP API:
  - `init` -> `server add --probe` -> `inbound add` -> `outbound generate-warp` -> `outbound add-link` -> `route add` -> `client add-bundle alice --export-dir ... --qr` -> `validate` -> `graph` -> `proxy render` (asserting exclusively `"type": "awg"`, zero `"type": "wireguard"`, `<redacted>` masking) -> `proxy deploy` + `proxy diff` -> `doctor` -> `state encrypt` -> `client revoke alice-warp` (transparently on encrypted state) -> `state decrypt` -> verifies revoked peer removal in rendered config.

### 1.4. Documentation & Cross-Platform Builds
- Complete `/README.md` with the step-by-step Acceptance Case walkthrough.
- Verified static cross-compilation via `make build-all` (`CGO_ENABLED=0`) for 5 target platforms:
  - `darwin/arm64`
  - `darwin/amd64`
  - `linux/amd64`
  - `linux/arm64`
  - `windows/amd64`

## 2. Final Quality Verification

- `go vet ./...` — 0 issues.
- `go test -race -count=1 ./...` — all packages PASS.
- `make build-all` — all 5 cross-platform static binaries built cleanly.
- `AGENTS.md` invariants: 0 occurrences of `InsecureIgnoreHostKey`, exclusively `"type": "awg"`, validation before atomic `0600` writes, fail-closed secret redaction by default, and rollback-safe sync.
