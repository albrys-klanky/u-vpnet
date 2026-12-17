# Phase 2 Report — AWG 3.1 Presets, Provider Parser & `u-sing-box` Compiler

**Status:** verified (`go vet ./...`, `go test -race -count=1 ./...`, `make build`).

---

## 1. Phase Objective

Implement AWG 3.1 DPI-evasion presets, an external WireGuard/AWG `.conf` parser (Cloudflare WARP, Proton VPN, Amnezia Premium), client `.conf` and QR code export, a deterministic `u-sing-box` server configuration compiler emitting **exclusively `"type": "awg"`**, and the corresponding CLI commands.

---

## 2. Changes (Phase 2 Files)

| File | Action | Purpose |
|---|---|---|
| `go.mod`, `go.sum` | updated | Added `github.com/skip2/go-qrcode` for terminal and PNG QR code generation. |
| `internal/awg/presets.go` | created | Generator for `rf-strict` and `rf-balanced` presets (random equal `S1==S2==S3==S4 >= 12`, point `H1..H4 = "1".."4"`, 32-byte `HeaderProtectionKey`, `RandomTrailers: true`, `DisableCookies: true`, QUIC-like `I1` without `<c>`, randomized timings) and `ClientOnlyObfuscationPreset` for WARP/Proton. |
| `internal/awg/conf_parser.go` | created | INI `.conf` parser for WireGuard and AmneziaWG: supports comments, IPv4/IPv6, domain endpoints, `Reserved`/`ClientID`, all AWG fields, automatic `PublicKey` derivation, and `--obfuscate` (`client_only` mode with zero wire-mutating fields). |
| `internal/awg/conf_export.go` | created | Client `.conf` export in PascalCase matching `amneziawg-tools/src/config.c` (`RandomTrailers = on/off`, `DisableCookies = on/off`), terminal QR (`RenderQRTerminal`), and `0600` PNG QR (`WriteQRPNG`). |
| `internal/awg/awg_test.go` | created | Tests for presets, WARP `.conf` parsing + `--obfuscate`, `on`/`off` serialization, and terminal/PNG (`0600`) QR generation. |
| `internal/compiler/compiler.go` | created | `RedactConfigJSON` helper (masks `private_key`, `header_protection_key`, `pre_shared_key`, `token`, `account_id` to `<redacted>` without HTML escaping). |
| `internal/compiler/usingbox/compiler.go` | created | Deterministic `u-sing-box` (`sing-box 1.14.9`, `with_gvisor,with_awg`) compiler: strictly `"type": "awg"` for all inbounds/outbounds (never `"type": "wireguard"`), topological `detour` sorting, automatic incoming `server_link` peer sync on target servers, omitting rules for empty profiles, mandatory catch-all `action: "reject"`, automatic `domain_resolver: "dns-local"` for domain peers, and `[225, 243, 217]` `reserved` serialization. |
| `internal/compiler/usingbox/compiler_test.go` | created | Tests for byte-for-byte determinism on `RU-VPS` and `NL-VPS`, absence of `"wireguard"`, topological order `ru-warp -> link-nl-*`, exclusion of revoked clients, secret redaction, and optional live `u-sing-box check`. |
| `internal/cli/root.go` | updated | Wired `usingbox.Compiler` and Phase 2 commands (`inbound`, `outbound`, `route`, `client`, `proxy`). |
| `internal/cli/network.go` | created | CLI commands `inbound add/list/remove`, `outbound import/add-link/list/remove`, `route add/list/remove`. |
| `internal/cli/client.go` | created | CLI commands `client add/list/export/revoke` with automatic cascade MTU selection (`1220` single-hop, `1140` multi-hop). |
| `internal/cli/proxy.go` | created | CLI command `proxy render <server-id>` (secrets masked on stdout by default; `0600` write with `--out`). |
| `internal/cli/phase2_test.go` | created | Integration test covering all Phase 2 CLI commands (`inbound`, `outbound import`/`add-link`, `route`, `client add`/`export --qr`/`revoke`, `proxy render`). |

---

## 3. Verification Results

- `go vet ./...` — 0 issues.
- `go test -race -count=1 ./...` — `PASS` across all packages (`internal/awg`, `internal/cli`, `internal/compiler/usingbox`, `internal/crypto`, `internal/state`, `internal/validator`).
- `make build` — `./cmd/u-vpnet` builds cleanly (`CGO_ENABLED=0`).
