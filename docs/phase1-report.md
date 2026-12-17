# Phase 1 Report — Foundation & Pure State Core

**Status:** verified (`go vet ./...`, `go test -race -count=1 ./...`, `make build`).

---

## 1. Phase Objective

Initialize the `u-vpnet` Go module with minimal dependencies, build a pure core with zero network/SSH dependencies (`internal/crypto`, `internal/state`, `internal/validator`, `internal/graph`) featuring atomic `network.json` persistence, IPAM, strict graph and AWG 3.1 invariant validation, and the core CLI commands `init`, `validate`, and `graph`.

---

## 2. Changes (Phase 1 Files)

| File | Action | Purpose |
|---|---|---|
| `go.mod`, `go.sum` | created | Initialized Go module `github.com/albrys-klanky/u-vpnet` with minimal Phase 1 dependencies (`github.com/spf13/cobra`, `golang.org/x/crypto`). |
| `Makefile` | created | Targets: `build`, `test` (`-race`), `vet`, `fmt`, `build-all` (`CGO_ENABLED=0` for `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`), `clean`. |
| `.gitignore` | updated | Added `network.json`, `network.json.bak`, `.u-vpnet-cache/`, `out/` to prevent accidental secret leaks in Git. |
| `cmd/u-vpnet/main.go` | created | CLI entrypoint for `u-vpnet`. |
| `internal/crypto/crypto.go` | created | X25519 key generation and derivation (RFC 7748 clamping), non-zero 32-byte key generation (`PreSharedKey`, `HeaderProtectionKey`), `SHA256Hex`, OpenSSH fingerprint validation (`SHA256:<43-char-unpadded-b64>`), WARP `client_id -> [3]uint8` decoding, `RedactSecret`. |
| `internal/crypto/crypto_test.go` | created | Unit tests for crypto primitives, rejection of zero/short keys, SSH fingerprint format checks, and `client_id` decoding. |
| `internal/state/types.go` | created | `network.json` domain model (`schema_version: 1`, `EngineConfig`, `DefaultsConfig`, `Server`, `SSHConfig`, `Inbound`, `AWGServerConfig`, `AWGClientDefaults`, `Outbound`, `OutboundPeer`, `ReservedBytes`, `WARPMeta`, `Route`, `Client`) and deterministic lookup helpers. |
| `internal/state/ipam.go` | created | Deterministic IPAM: `DefaultInboundAddress` (`10.10.0.0/24 -> 10.10.0.1/24`) and `AllocateInboundIP` (allocates next free `/32` considering inbound interface, all clients, and incoming `server_link` peers, excluding network/broadcast addresses). |
| `internal/state/store.go` | created | Atomic `network.json` load/save: mandatory validation before write, `SetEscapeHTML(false)` (preserves CPS tags `<b ...>` without `\u003c`), temp file in the same directory -> `chmod 0600` -> `fsync` -> `.bak` backup (`0600`) -> `os.Rename`. |
| `internal/state/store_test.go` | created | Tests refusing saves on validation errors, `0600` permissions, `.bak` creation, CPS tag and `reserved` round-trip fidelity, and IPAM allocation. |
| `internal/validator/cps.go` | created | Strict CPS signature parser for `I1..I5` matching `u-sing-box` (`transport/awg/endpoint.go:422-442`): allows only `<b>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` in `1..1000`); strictly rejects `<c>`, `<d>`, `<ds>`, `<dz>`. Parsers for `H1..H4` ranges (non-zero `uint32`) and timings (`uint16` / `(off)`). |
| `internal/validator/validator.go` | created | Full graph and invariant validation: uniqueness of IDs/tags/ports/IPs/keys, prohibition of inline SSH keys, `private_key -> public_key` consistency, AWG 3.1 rules (`S1..S4 >= 12` with `HeaderProtectionKey`, non-overlapping `H1..H4`), prohibition of `reserved` with wire-mutating fields, `detour` and global `server_link` cycle detection, cascade MTU across the full path, and unique WARP `account_id` per VPS. |
| `internal/validator/validator_test.go` | created | Valid Acceptance Case test plus negative tests: `<c>` CPS tag, `S2 < 12` with HPK, `H1/H2` overlap, duplicate WARP account, cascade MTU violation, `reserved` conflict with wire mutation, and `detour` cycle. |
| `internal/graph/graph.go` | created | Network topology rendering in `ascii` and Graphviz `dot` (`digraph u_vpnet`). |
| `internal/cli/root.go` | created | Cobra CLI skeleton, global flags `--state`, `--json`, `--show-secrets`, and Phase 1 commands: `init`, `validate`, `graph`. |
| `internal/cli/root_test.go` | created | Integration test for `init`, `validate`, and `graph --format ascii|dot`. |

---

## 3. Key Implementation Details

- **`reserved` Serialization:** standard `encoding/json` encodes Go `[]uint8` as Base64; `state.ReservedBytes` implements custom `MarshalJSON`/`UnmarshalJSON` to serialize as a JSON array `[225, 243, 217]`.
- **Disable JSON HTML Escaping:** `json.Encoder.SetEscapeHTML(false)` in `state.Save` keeps CPS tags `<b 0x...>` intact rather than escaping `<` to `\u003c`.
- **Pure-Core Layer Boundaries:** `internal/crypto`, `internal/state`, `internal/validator`, and `internal/graph` have zero network, HTTP, or SSH dependencies.

---

## 4. Verification Results

- `go vet ./...` — 0 issues.
- `go test -race -count=1 ./...` — `PASS` across all packages (`internal/cli`, `internal/crypto`, `internal/state`, `internal/validator`).
- `make build` — `./cmd/u-vpnet` builds cleanly (`CGO_ENABLED=0`).
