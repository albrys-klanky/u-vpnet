# Phase 0 Verification Report (Verification Spike)

> **Verified sources and live test runs:**
> - **`amnezia-vpn/amnezia-box` audit:** release `v1.260910.0` (commit `1672448`, `sing-box 1.12.x`, `amneziawg-go/v3 v3.1.20260828`) — built on `go1.25.5`; revealed critical blockers for server inbound mode and `detour`.
> - **`albrys-klanky/u-sing-box` verification (selected proxy engine):** branch `feat/amneziawg-3.1` (commit `c6a5c16`, PR #2, `sing-box 1.14.9`, `u-wireguard-go v0.0.8-0.20261214164431-c850776d190d`) — statically compiled (`CGO_ENABLED=0 -tags with_gvisor,with_awg`) on `go1.26.12`; Acceptance Case reference configs (100% `"type": "awg"`, zero `"wireguard"`) passed both `check` and `run` with 0 errors.
> - **Protocol and client `.conf`:** `amnezia-vpn/amneziawg-go` (`v3.1.20260828`) and `amnezia-vpn/amneziawg-tools` (`src/config.c`).
> - **Cloudflare WARP API:** live `POST` + `PATCH` requests against `https://api.cloudflareclient.com/v0a2158/reg`.

---

## Summary Table (7 Items)

| # | Analysis Item | Status | Key Finding |
|---|---|---|---|
| 1 | `endpoints[]` in `amnezia-box` vs `u-sing-box` | **Adjusted -> adopt `u-sing-box` exclusively** | In stock `amnezia-box`, `"type": "awg"` **does not work as a server inbound**. In `u-sing-box` (`feat/amneziawg-3.1`), `"type": "awg"` is a complete bidirectional endpoint covering all scenarios **without `"wireguard"`** |
| 2 | Traffic splitting behind second hop (`NL-VPS`) | **Confirmed** | Two `server_link` tunnels (`"type": "awg"` with obfuscation disabled) + `source_ip_cidr` on `NL-VPS` (`nl-awg-in`) work end to end |
| 3 | Nested traffic (`detour`) and cascading MTU | **Adjusted (fixed in `u-sing-box`)** | In `amnezia-box`, `awg -> detour -> wg` panics with `SIGSEGV`, and `awg -> detour -> awg` fails to start. In **`u-sing-box`**, `awg -> detour -> awg` **works natively** |
| 4 | Engine releases & binary resolution | **Confirmed** | `amnezia-box` releases are source-only (`assets: []`). `u-sing-box` has PR #2 and PR #12 (`SHA256SUMS` + SLSA) in progress -> support local cross-compilation + `--binary` + GitHub Releases |
| 5 | AWG 3.1 specifics & plain WG via `"awg"` | **Adjusted** | CPS tag `<c>` does not exist in `amneziawg-go v3.1` or `u-sing-box`; `ContentPaddingAddition` is client-side; client `.conf` booleans must be `on`/`off` |
| 6 | Native Cloudflare WARP registration | **Confirmed** | `POST /v0a2158/reg` + `PATCH /v0a2158/reg/{id}` (`warp_enabled: true`) -> HTTP 200; `client_id` decodes to 3-byte `reserved`, which works in `u-sing-box` `"type": "awg"` even alongside `jc/jmin/jmax/i1` |
| 7 | Security, reliability, and lockout prevention | **Confirmed** | `u-sing-box check` does not invoke `box.Start()`, so post-restart healthcheck + automatic rollback in `proxy sync` are mandatory |

---

## Detailed Breakdown

### 1. `endpoints[]` in `amnezia-box` vs `u-sing-box`
**Status: Adjusted -> use `u-sing-box` exclusively with `"type": "awg"`**

#### Audit of Stock `amnezia-vpn/amnezia-box v1.260910.0` (kept for historical rationale)
* **Critical defects in stock `amnezia-box` `"type": "awg"`:**
  1. **Ignored `listen_port`:** `protocol/awg/endpoint.go:47-52` passes `DefaultDialer` into `transport/awg/bind.go:33-85`. `Open(port)` calls `DefaultDialer.ListenPacket(ctx, 0.0.0.0:port)`, but `common/dialer/default.go:302-312` ignores `destination.Port` and binds an ephemeral port (`d.udpAddr4 == ""`).
  2. **Missing inbound routing into `sing-box` router:** `Endpoint.NewConnectionEx` and `Endpoint.NewPacketConnectionEx` are defined in `protocol/awg/endpoint.go:217-259` but **never called** (`awg.NewDevice` in `transport/awg/device.go:41` does not even accept a `Handler`). With `useIntegratedTun: false` (`transport/awg/tun_network.go:24`), it creates a client-only `amneziawg-go/v3/tun/netstack.CreateNetTUN` without gVisor `NewTCPForwarder`/`NewUDPForwarder`. With `useIntegratedTun: true` (`transport/awg/tun_system.go:49`), packets enter a kernel TUN and bypass the `sing-box` router.
  3. **Schema & client limitations:** camelCase `useIntegratedTun` without `omitempty` (`option/awg.go:10`), `preshared_key` without underscore, **no `reserved` field** in `AwgPeerOptions`, hardcoded `RemoteIsDomain: false` (`protocol/awg/endpoint.go:50`), uninitialized `Endpoint.dnsRouter`.

#### Verification of `albrys-klanky/u-sing-box` (`feat/amneziawg-3.1`, commit `c6a5c16`)
* **All 4 `amnezia-box` defects are resolved:**
  1. **Exact `listen_port`:** `transport/awg/endpoint.go:468-496` uses `conn.NewStdNetBind(listenerControl)` (via `dialer.UDPListener`).
  2. **Full inbound routing:** `protocol/awg/endpoint.go:86` passes `Handler: ep`, and `transport/awg/device_stack.go:81-97` attaches gVisor `NewTCPForwarder`, `NewUDPForwarder`, and `NewICMPForwarder`.
  3. **Clean schema (`option/awg.go:17-68`):** `"type": "awg"` (`constant/proxy.go:20`), no `useIntegratedTun` (standard `system: bool, omitempty`), `peers[].pre_shared_key`, `peers[].reserved: []uint8`, `peers[].persistent_keepalive_interval: *AWGUint16Range`, and peer domain resolution (`RemoteIsDomain` + `ResolvePeer` in `protocol/awg/endpoint.go:67-70,116-118`).
  4. **Single `"type": "awg"` endpoint:** plain WireGuard is fully covered by `"type": "awg"` with obfuscation disabled (`"type": "wireguard"` is never emitted, and the `with_wireguard` build tag is not even required).

---

### 2. Traffic Splitting Behind the Second Hop (`NL-VPS direct` vs `NL-VPS -> NL-WARP`)
**Status: Confirmed**

* In `u-sing-box`, `protocol/awg/endpoint.go` forwards `metadata.Source` (peer tunnel IP) to `router`, matching `source_ip_cidr` rules cleanly.
* Two distinct server links (`link-nl-direct` -> `10.20.0.2/32`, `link-nl-warp` -> `10.20.0.3/32`), both `"type": "awg"` with obfuscation disabled, terminate on `nl-awg-in` (`"type": "awg"`, plain) on `NL-VPS`, where `route.rules` dispatch them to `direct` and `nl-warp` (`"type": "awg"`, plain + `reserved`).
* A catch-all `{"inbound": ["..."], "action": "reject"}` rule is appended to every inbound's route rules to prevent unrouted traffic from leaking direct.

---

### 3. Nested Traffic (`detour` AWG over AWG) and Cascading MTU
**Status: Adjusted (fix confirmed in `u-sing-box`)**

* **In `amnezia-box v1.260910.0`:**
  * `awg -> detour -> wireguard`: **`SIGSEGV` panic** (`b.ctx == nil` in `transport/awg/bind.go:27-34`).
  * `awg -> detour -> awg`: **fatal startup failure** (`connect udp [::]:0: no route to host`).
* **In `u-sing-box` (`feat/amneziawg-3.1`):**
  * `protocol/awg/endpoint.go:61-63` forbids combining `detour` and `listen_port`.
  * `transport/awg/endpoint.go:497-503` + `transport/awg/client_bind.go` open the UDP socket through the parent `detour` (`c.dialer.ListenPacket(c.bindCtx, c.destination)`), and `scripts/e2e-awg-netns.sh:555-660` includes a dedicated E2E test for `awg-inner -> detour -> awg-outer`.
  * **Live test on built `u-sing-box` (`with_gvisor,with_awg`):** `RU-VPS` with `link-nl-direct` (`type: "awg"`, `detour: "ru-warp"`) and `link-nl-warp` (`type: "awg"`, `detour: "ru-warp"`) over `ru-warp` (`type: "awg"`, `jc/jmin/jmax/i1` + `reserved`) passed `check` and started in `0.01s`, logging `endpoint/awg[ru-warp]: outbound packet connection to 203.0.113.20:51820` for both links.
* **Cascading MTU:** `RU-WARP` `1280` -> `link-nl-*` over `RU-WARP` `1180` -> client `RU-WARP` profile `1220`, client `NL-VPS` / `NL-WARP` profiles `1140`.

---

### 4. `u-sing-box` Releases and Binary Resolution
**Status: Confirmed**

* `amnezia-vpn/amnezia-box` publishes source-only releases (`assets: []`).
* `albrys-klanky/u-sing-box` currently has PR #2 (`feat/amneziawg-3.1`), PR #3 (`chore/rename-u-sing-box`), and PR #12 (`ci/release-workflow` for `v*-u.*` tags with `SHA256SUMS` and SLSA) open.
* Static cross-compilation of `u-sing-box` on `go1.26.12` with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -tags "with_gvisor,with_awg"` succeeds cleanly with zero CGO dependencies.
* The `u-sing-box` binary resolver supports 3 strategies: (a) local cross-compilation (pinned commit, cache + SHA-256) + SFTP upload; (b) local `--binary`; (c) downloading from `u-sing-box` GitHub Releases with `SHA256SUMS` verification once published.

---

### 5. AmneziaWG 3.1 Specifics and Plain WireGuard via `"type": "awg"`
**Status: Adjusted**

* **Confirmed (`u-sing-box/transport/awg/endpoint.go:171-289` and `amneziawg-go/v3 v3.1.20260828`):**
  * `HeaderProtectionKey` (32-byte non-zero Base64 key) requires `S1..S4 >= 12` (`HeaderCipherNonceSize = 12`).
  * `H1..H4` are single values or `"min-max"` ranges that must not include `0` and must not overlap. With `HeaderProtectionKey + RandomTrailers: true`, the safe preset uses equal `S1 == S2 == S3 == S4 >= 12` and single-value `H1..H4 = "1".."4"` (preventing false positives in `receive.go:618-655`).
  * With obfuscation disabled (`s1..s4`, `h1..h4`, `header_protection_key`, `random_trailers`, `disable_cookies`, and `jc`/`jmin`/`jmax`/`i1..i5` omitted), `"type": "awg"` operates as plain WireGuard.
* **Adjustments:**
  1. **Tag `<c>` is NOT supported** in either `amneziawg-go/v3 v3.1.20260828` (`device/obf.go:11-20`) or `u-sing-box` (`transport/awg/endpoint.go:422-442`). The `u-sing-box` validator strictly allows: `<b 0x...>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` in `1..1000`).
  2. `ContentPaddingAddition` is documented in `amneziawg-go/README.md` as a **client-side** parameter (recommended on both sides, not mandatory on the server).
  3. In client `.conf` files (`amneziawg-tools/src/config.c`, `parse_bool`), `RandomTrailers` and `DisableCookies` must be written strictly as **`on` / `off`**, never `true`/`false`.

---

### 6. Native Cloudflare WARP Registration (without `wgcf`)
**Status: Confirmed (live API test + `u-sing-box` verification)**

* `POST https://api.cloudflareclient.com/v0a2158/reg` (`User-Agent: okhttp/3.12.1`, `CF-Client-Version: a-6.10-2158`) -> `HTTP 200` (`warp_enabled: false`, `id`, `token`, `config.client_id`, `config.interface.addresses`, `config.peers[0]`).
* `PATCH https://api.cloudflareclient.com/v0a2158/reg/{id}` (`Authorization: Bearer {token}`, `{"warp_enabled": true}`) -> `HTTP 200`, `warp_enabled: true`.
* Base64 decoding `config.client_id` yields exactly 3 bytes (`reserved`, e.g. `[225, 243, 217]`).
* **Key `u-sing-box` advantage:** in `transport/awg/endpoint.go:113-115`, `peers[].reserved` is **allowed alongside client-side obfuscation (`jc`, `jmin`, `jmax`, `i1..i5`)** and disallowed only with wire-mutating fields (`s1..s4`, custom `h1..h4`, `header_protection_key`, `random_trailers`). This allows `RU-WARP` to combine client-side AWG obfuscation with WARP's native 3-byte `reserved` header.

---

### 7. Security, Reliability, and Lockout Prevention
**Status: Confirmed**

* Strict `HostKeyCallback` (`SHA256:...`), `0600` atomic `network.json` writes + `.bak`, prohibition of SSH secrets in state, secret redaction in `diff`/logs, and non-destructive `ufw` handling (UDP ports only, never touching SSH) are codified in `AGENTS.md`.
* Because `u-sing-box check` only calls `box.New(...)` without `box.Start()`, post-restart healthchecks (2–3s) and automatic rollback in `proxy sync` are mandatory.

---

## Phase 0 Repository Artifacts

* `docs/phase0-verification-report.md` — this report.
* `docs/amnezia-box-schema.md` — complete `u-sing-box` JSON schema specification (100% `"type": "awg"`, zero `"wireguard"`), historical audit of `amnezia-box`, client `.conf` format, and verified `RU-VPS` / `NL-VPS` configs.
* `AGENTS.md` — engineering rules and hard invariants for `u-vpnet` and `u-sing-box`.
* `docs/architecture.md` — `network.json` schema, `u-vpnet` CLI tree, and Phase 1–6 implementation plan.

---

## Recorded Decisions for Phase 1

1. **CLI binary and Go module name:** binary `u-vpnet`, Go module `github.com/albrys-klanky/u-vpnet`.
2. **Proxy engine:** `u-sing-box` exclusively (no multi-platform engine abstraction).
3. **Repository layout:** flat Go layout at repository root (`go.mod`, `cmd/u-vpnet`, `internal/...`) alongside `docs/` and `AGENTS.md`.
