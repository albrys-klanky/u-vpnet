# AGENTS.md — Engineering Rules and Hard Invariants for `u-vpnet`

This document defines the mandatory architectural boundaries, security rules, and technical invariants for `u-vpnet`. Every code or documentation change must comply with them.

---

## 1. Hard Invariants

1. **No `ssh.InsecureIgnoreHostKey()`.**
   Using `ssh.InsecureIgnoreHostKey()` is strictly forbidden anywhere—in production code or in tests connecting to real servers. Every SSH connection must verify the `SHA256:...` host key fingerprint stored in `network.json` through a strict `HostKeyCallback`.
2. **Validate before persisting state.**
   Every mutation to `network.json` must pass `validator.Validate(state)` before an atomic write to disk (temporary file in the same directory -> `chmod 0600` -> `fsync` -> `.bak` backup -> `rename`). Inline private SSH keys inside `network.json` are **forbidden** (only `key_path` or `ssh-agent` is allowed for key auth); optional `ssh.password` may be stored in `network.json` (which is always written `0600` and recommended to be encrypted with `u-vpnet state encrypt`) or supplied at runtime via `UVPNET_SSH_PASSWORD[_<SERVER_ID>]` / `--ask-pass`.
3. **Strict adherence to the verified `u-sing-box` schema and determinism.**
   The compiler (`internal/compiler/usingbox`) targets **`u-sing-box` exclusively** and generates JSON strictly according to `docs/amnezia-box-schema.md` (never guessing field names):
   - all generated server configs use **`"type": "awg"` exclusively** (`"type": "wireguard"` is **never** emitted; plain WireGuard is compiled as `"type": "awg"` with obfuscation parameters omitted);
   - uses `pre_shared_key` (with underscore), `reserved: [3]uint8` (when wire-mutating fields `s1..s4`/`h1..h4`/`header_protection_key`/`random_trailers` are not set), and omits `system` (`false`, userspace gVisor stack);
   - endpoint order (`detour` providers strictly before dependents), peer order, route rule order, and key order are deterministic—the same `network.json` must produce byte-for-byte identical JSON and a stable SHA-256 digest for drift detection.
4. **Secret redaction by default.**
   SSH passwords (`ssh.password`), private keys (`private_key`), `header_protection_key`, `pre_shared_key`, and WARP `token` / `account_id` must never be printed to stdout, stderr, logs, JSON listings, or `proxy diff` without an explicit `--show-secrets` flag (or an explicit client config export).
5. **Idempotent, rollback-safe deployment.**
   Every `proxy sync` on a server must follow the exact sequence:
   `upload tmp (0600)` -> `u-sing-box check -c <tmp>` -> `backup current` -> `atomic mv` -> `systemctl restart` -> `healthcheck (2-3s)` -> automatic rollback to backup on any error.
   When managing `ufw`, only required UDP ports may be added (when `ufw` is active); modifying or deleting SSH rules is strictly forbidden.

---

## 2. Specific Technical Invariants for AWG 3.1 and `u-sing-box` (from Phase 0)

- **`"type": "awg"` only:** no `"type": "wireguard"` endpoints anywhere. Three `"type": "awg"` operating modes:
  1. full AWG 3.1 (server + clients);
  2. client-side obfuscation over plain WireGuard (`jc`/`jmin`/`jmax`/`i1..i5` + optional `reserved` for WARP, with `s1..s4 = 0` and no custom `h1..h4`, `header_protection_key`, `random_trailers`, or `disable_cookies`);
  3. plain WireGuard (all obfuscation fields omitted; optional `reserved`).
- **CPS signatures (`I1`..`I5`):** the `u-sing-box` validator (`transport/awg/endpoint.go:422-442`) and `amneziawg-go/v3` strictly accept `<b 0x...>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` in `1..1000`). **Never generate `<c>`, `<d>`, `<ds>`, or `<dz>`**—`u-sing-box` rejects them with `unknown CPS tag`.
- **`HeaderProtectionKey` and `S1–S4` rules:** whenever `header_protection_key` is non-empty, all four of `s1`, `s2`, `s3`, and `s4` must be `>= 12`, and the key must not be all zeros. Upper bounds follow `u-sing-box` / `u-wireguard-go` packet limits (`S1 <= 65379`, `S2 <= 65435`, `S3 <= 65463`, `S4 <= 1280`), permitting real Amnezia Premium configs (`S1..S3 > 1000`). When `random_trailers == true` and `header_protection_key != ""`, presets set `s1 == s2 == s3 == s4 >= 12` and single-value `h1="1"`, `h2="2"`, `h3="3"`, `h4="4"`.
- **`reserved` rule:** `peers[].reserved` (`[3]uint8`) is forbidden together with `s1..s4 > 0`, custom `h1..h4`, `header_protection_key`, or `random_trailers`, and **allowed** in plain WireGuard mode as well as with client-side obfuscation (`jc`, `jmin`, `jmax`, `i1..i5`).
- **`detour` + `listen_port` prohibition:** an endpoint with `detour` must not set `listen_port != 0`.
- **Client `.conf` export:** boolean fields `RandomTrailers` and `DisableCookies` must serialize strictly as `on` / `off` (per `amneziawg-tools/src/config.c`), never `true`/`false`. `PersistentKeepalive` supports both single numbers (`25`) and ranges (`25-35`).
- **Cascading MTU:** every nested hop must have a strictly smaller MTU than its parent tunnel (accounting for WireGuard base overhead `60` bytes + AWG 3.1 `S4` + `ContentPaddingAddition` upper bound per hop, down to `576` for deep 3+ hop chains).

---

## 3. Architectural Layer Boundaries

- **Pure core (no network, SSH, or HTTP):**
  `internal/state`, `internal/validator`, `internal/crypto`, `internal/awg`, `internal/compiler/...`
  - Must not import (directly or transitively) `internal/sshclient`, `internal/warp`, `internal/ops`, `internal/binary`, `net/http`, or `golang.org/x/crypto/ssh`.
  - Covered by fast, deterministic unit and golden tests.
- **Effects & adapters layer:**
  `internal/binary`, `internal/warp`, `internal/sshclient`, `internal/ops`
  - Targets `u-sing-box` directly (config compilation in `internal/compiler/usingbox`, binary resolution in `internal/binary`).
  - Server operations are tested against a local mock SSH/SFTP server (including a negative test verifying MitM blocking on host key mismatch).
- **Thin CLI layer (`internal/cli`, `cmd/u-vpnet`):**
  Cobra flag parsing, output formatting, and dispatching to core/ops services only.

---

## 4. Testing and Verification Requirements

- Run `go test -race ./...` and `go vet ./...` before completing every phase.
- All compiler changes must have golden/unit tests and be verified with `u-sing-box check` when a `u-sing-box` binary is available.
- Use cross-platform Go constructs (`filepath`, atomic `os.Rename` within the same directory, `CGO_ENABLED=0` static builds for `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, and `windows/amd64`).
