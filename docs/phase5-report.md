# Phase 5 Report — Native Cloudflare WARP API & High-Level Workflows

## 1. Implemented Components

### 1.1. Native Cloudflare WARP Client (`internal/warp`)
- `internal/warp/client.go`:
  - External-binary-free registration: X25519 key pair generation -> `POST /v0a2158/reg` -> `PATCH /v0a2158/reg/{id}` (`{"warp_enabled": true}` with `Authorization: Bearer <token>`).
  - Decodes `config.client_id` into a 3-byte `reserved` array (`crypto.DecodeWARPClientID`).
  - Transport support: direct HTTPS, `--proxy <http|https|socks5|socks5h>`, and `--via-server <id>` (HTTPS tunneled over `direct-tcpip` through a pinned SSH connection).
  - Conversion to `state.Outbound` (`ToOutbound`):
    - with `--obfuscate`: `client_only` mode (`Jc/Jmin/Jmax/I1` + `reserved`, without wire-mutating `S1..S4`/`H1..H4`),
    - without `--obfuscate`: `plain` mode preserving `reserved`,
    - stores `WARPMeta{AccountID, Token, ClientID, CreatedAt}` to enforce per-VPS WARP account uniqueness.
  - `ProbeEndpoints`: tests reachability and latency of common WARP Anycast `IP:port` endpoints from the target VPS over SSH, sorted by lowest RTT.
- `internal/warp/client_test.go`: `httptest.Server` tests covering full `POST` + `PATCH` + `reserved` + `validator.Validate`, SSH-tunneled registration (`direct-tcpip`), and `ProbeEndpoints`.

### 1.2. High-Level CLI Workflows (`internal/cli/network.go`, `internal/cli/client.go`, `internal/cli/phase5_test.go`)
- `u-vpnet outbound generate-warp <server-id> <outbound-id> [--obfuscate] [--endpoint <ip:port>] [--proxy <url>] [--via-server <id>] [--probe] [--detour <id>] [--mtu <n>] [--ipv6]`
- `u-vpnet client add-bundle <user> --server <id> --inbound <id> --profiles warp,nl-direct,nl-warp [--psk] [--export-dir <dir>] [--qr]` — atomically creates a multi-profile bundle with automatic cascade MTU computation (`1220` for single-hop, `1140` for multi-hop) and optional immediate export of `.conf` (`0600`) and PNG QR codes (`0600`).

## 2. Quality Verification

- `go vet ./...` — 0 issues.
- `go test -race -count=1 ./...` — all packages PASS (`internal/warp`, `internal/cli`, etc.).
- `make build` — static `CGO_ENABLED=0` build succeeds.
