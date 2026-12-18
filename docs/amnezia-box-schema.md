# `u-sing-box` JSON Configuration Specification

> **Phase 0 Decision:**
> - **Proxy engine:** `github.com/albrys-klanky/u-sing-box` (branch `feat/amneziawg-3.1`, commit `c6a5c16cf42b9d086c8e090331c082b4281ce626`, PR #2) — `u-vpnet` uses `u-sing-box` exclusively.
> - **Upstream base:** `sing-box 1.14.9`, `go 1.26.0`, `github.com/albrys-klanky/u-wireguard-go v0.0.8-0.20261214164431-c850776d190d`
> - **Build:** `CGO_ENABLED=0 GOOS=linux GOARCH=amd64`, minimum build tags `with_gvisor,with_awg` (or the full tag set from `scripts/build-awg-linux-amd64.sh` with `+with_awg`)
> - **Single endpoint type:** the entire network uses **`"type": "awg"` exclusively** (`"type": "wireguard"` is **never** used; plain WireGuard is represented as `"type": "awg"` with obfuscation disabled).

---

## 1. Why Stock `amnezia-vpn/amnezia-box v1.260910.0` Was Rejected (Phase 0 Audit)

Source inspection of `amnezia-vpn/amnezia-box` (`v1.260910.0`, `1672448`, `amneziawg-go/v3 v3.1.20260828`) and live test runs uncovered 4 critical blockers in its `"type": "awg"` implementation:

1. **Ignored `listen_port`:** `transport/awg/bind.go:33-85` passes the port to `DefaultDialer.ListenPacket`, but `common/dialer/default.go:302-312` ignores `destination.Port` and binds an ephemeral port instead.
2. **Missing inbound routing:** `Endpoint.NewConnectionEx` / `NewPacketConnectionEx` (`protocol/awg/endpoint.go:217-259`) are never wired up; `transport/awg/tun_network.go:24` uses a client-only `netstack.CreateNetTUN` without gVisor `NewTCPForwarder`/`NewUDPForwarder`.
3. **Broken `detour`:** `awg -> detour -> wireguard` panics with `SIGSEGV` (`b.ctx == nil` in `transport/awg/bind.go:27-34`), and `awg -> detour -> awg` fails on startup (`connect udp [::]:0: no route to host`).
4. **Client limitations:** no `reserved` field in `AwgPeerOptions`, hardcoded `RemoteIsDomain: false` (no domain resolution), camelCase `useIntegratedTun` without `omitempty`, and `preshared_key` without an underscore.

---

## 2. `"type": "awg"` Schema in `u-sing-box` (`option/awg.go`, `protocol/awg/endpoint.go`, `transport/awg/endpoint.go`)

`u-sing-box` implements a full bidirectional `sing-box 1.14.9` endpoint (`C.TypeAWG = "awg"`):
- `transport/awg/device_stack.go`: gVisor stack with `NewTCPForwarder`, `NewUDPForwarder`, `NewICMPForwarder`, and `Handler: ep` -> full server inbound with `metadata.Source` and `source_ip_cidr` matching.
- `transport/awg/endpoint.go:468-503`: direct mode uses `conn.NewStdNetBind` (exact `listen_port`), while `detour` mode uses `ClientBind` -> native nested `awg -> detour -> awg`.
- `protocol/awg/endpoint.go:61-63`: strict rejection of simultaneous `listen_port` and `detour`.
- `transport/awg/endpoint.go:108-116`: `peers[].reserved` (`[3]uint8`) is natively supported and **compatible with client-side obfuscation (`jc`, `jmin`, `jmax`, `i1..i5`, timings)**; forbidden only when combined with wire-mutating fields (`s1..s4 > 0`, custom `h1..h4`, `header_protection_key`, `random_trailers`).

### 2.1. `AWGEndpointOptions` Fields (`option/awg.go:17-58`)

| JSON Field | Go Type | Required | Notes |
|---|---|---|---|
| `type` | `string` | yes | Always `"awg"` |
| `tag` | `string` | yes | Unique endpoint tag |
| `system` | `bool` | no | Defaults to `false` (omit for userspace gVisor stack) |
| `name` | `string` | no | Interface name (only when `system: true`) |
| `private_key` | `string` | yes | 32-byte Base64 X25519 private key |
| `address` | `[]string` | yes | List of CIDRs (`["10.10.0.1/24"]`, `["172.16.0.2/32"]`) |
| `mtu` | `uint32` | no | Defaults to `1408` (or `max(1280, 1408-s4)`). Set explicitly along the cascade: WARP `1280`, server link over WARP `1180` |
| `listen_port` | `uint16` | no | Server UDP listen port; forbidden when `detour` is set |
| `detour` | `string` | no | From `DialerOptions` — tag of the parent `awg` endpoint |
| `domain_resolver` | `string\|obj` | no | From `DialerOptions` — DNS resolver tag when `peers[].address` is a domain |
| `udp_timeout` | `string` | no | UDP NAT timeout (e.g. `"5m"`) |
| `workers` | `int` | no | Number of crypto worker goroutines |
| `jc` | `uint16` | no | Number of junk packets before handshake (client option, recommended `4-12`) |
| `jmin`, `jmax` | `uint16` | no | Junk packet size bounds: `jmin <= jmax`, `jmax > 0` when `jc > 0`, `jmax <= MaxMessageSize - overhead` |
| `s1`, `s2`, `s3`, `s4` | `uint16` | no | Server prefix padding. Upper limits match `u-sing-box` / `u-wireguard-go` (`s1 <= 65379`, `s2 <= 65435`, `s3 <= 65463`, `s4 <= 1280`, supporting Amnezia Premium configs with `S1..S3 > 1000`). When `header_protection_key != ""`, **all four must be `>= 12`** (`transport/awg/endpoint.go:257-262`). Omit (`0`) for plain WireGuard |
| `h1`, `h2`, `h3`, `h4` | `*AWGUint32Range` | no | JSON number (`1`) or string (`"1"`, `"100-200"`). Must not include `0` and must not overlap (`endpoint.go:199-235`). With `header_protection_key + random_trailers`, `"1"`, `"2"`, `"3"`, `"4"` is recommended |
| `i1`..`i5` | `string` | no | Pre-handshake CPS signatures (client option). The `u-sing-box` validator (`transport/awg/endpoint.go:422-442`) strictly accepts: `<b 0x...>` (even hex length), `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` in `1..1000`). **Tags `<c>`, `<d>`, `<ds>`, `<dz>` are rejected.** |
| `header_protection_key` | `string` | no | 32-byte Base64 ChaCha20 key (non-zero; server option, must match on both sides) |
| `content_padding_addition` | `*AWGUint16Range` | no | Number or `"min-max"` (client option; recommended on both sides for AWG tunnels) |
| `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts` | `*AWGUint16Range` | no | Number, `"min-max"`, or `"(off)"` |
| `random_trailers` | `bool` | no | Server option; must match on client and server. Recommended: `s1 == s2 == s3 == s4 >= 12` with single-value `h1..h4 = "1".."4"` |
| `disable_cookies` | `bool` | no | Server option; disables Cookie Reply under load |
| `peers` | `[]AWGPeer` | no | List of peers |

### 2.2. `AWGPeer` Fields (`option/awg.go:60-68`)

| JSON Field | Go Type | Notes |
|---|---|---|
| `address` | `string` | Peer IP address or domain (empty for incoming client peers) |
| `port` | `uint16` | Remote peer port (`0` for incoming client peers) |
| `public_key` | `string` | 32-byte Base64 X25519 public key |
| `pre_shared_key` | `string` | **With underscore** (`pre_shared_key`), 32-byte Base64 |
| `allowed_ips` | `[]string` | List of CIDRs (required for every peer) |
| `persistent_keepalive_interval` | `*AWGUint16Range` | JSON number (`25`) or range string (`"25-35"`) |
| `reserved` | `[]uint8` | Exactly 3 bytes (`[225, 243, 217]`) for Cloudflare WARP; allowed in plain WireGuard and client-side obfuscation (`jc`/`jmin`/`jmax`/`i1..i5`), forbidden with `s1..s4`/`h1..h4`/`header_protection_key`/`random_trailers` |

### 2.3. `"type": "awg"` Operating Modes

1. **Full AWG 3.1 (server + clients, `ru-awg-in`):** equal `s1..s4 >= 12`, `h1..h4 = "1".."4"`, `header_protection_key`, `random_trailers: true`, `disable_cookies: true`; clients additionally configure `jc`, `jmin`, `jmax`, `i1`, `content_padding_addition`, and randomized timings.
2. **Plain WG + client-side AWG obfuscation (`ru-warp`):** `s1..s4`, `h1..h4`, `header_protection_key`, `random_trailers`, and `disable_cookies` are **omitted**; configures `jc`, `jmin`, `jmax`, `i1` (QUIC/DNS CPS without `<c>`), and `peers[0].reserved`.
3. **Plain WG (obfuscation disabled: `link-nl-direct`, `link-nl-warp`, `nl-awg-in`, `nl-warp`):** all obfuscation parameters omitted; optional `peers[0].reserved` (for `nl-warp`).

---

## 3. `outbounds[]`, `dns`, and `route` Sections (`sing-box 1.14.9`)

- `outbounds`: `[{"type": "direct", "tag": "direct"}]`.
- `dns`: typed servers (`{"type": "local", "tag": "dns-local"}`, `{"type": "udp", "tag": "dns-warp", "server": "1.1.1.1", "detour": "ru-warp"}`).
- `route`: `default_domain_resolver: "dns-local"`, rules matching `inbound` and `source_ip_cidr` with `action: "route"` / `action: "reject"` (a catch-all `reject` rule at the end of every inbound's ruleset prevents unrouted traffic from leaking direct).
- The compiler always orders `endpoints[]` deterministically (`detour` providers strictly before dependents, then lexicographically by tag).

---

## 4. Client `.conf` Format for AWG 3.1 (`amneziawg-tools/src/config.c`)

- All AWG 3.1 parameters are emitted in `[Interface]` using **PascalCase**.
- Booleans `RandomTrailers` and `DisableCookies` serialize strictly as **`on` / `off`** (`config.c` does not accept `true`/`false`).
- In `[Peer]`: `PublicKey`, `PresharedKey` (optional), `Endpoint`, `AllowedIPs`, `PersistentKeepalive`.

---

## 5. Reference Acceptance-Case Configs (100% `"type": "awg"`, verified with `u-sing-box check` and `run`)

Both configurations below passed `u-sing-box check` (version `1.14.9-u-awg3.1`, build tags `with_gvisor,with_awg`, 0 errors, 0 warnings) and a clean `u-sing-box run` startup in `0.01s` (both `link-nl-*` links established `outbound packet connection to 203.0.113.20:51820` through `endpoint/awg[ru-warp]`).

### 5.1. `RU-VPS` (`ru-vps.json`)

```json
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "type": "local",
        "tag": "dns-local"
      },
      {
        "type": "udp",
        "tag": "dns-warp",
        "server": "1.1.1.1",
        "detour": "ru-warp"
      }
    ],
    "final": "dns-local"
  },
  "endpoints": [
    {
      "type": "awg",
      "tag": "ru-awg-in",
      "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
      "address": [
        "10.10.0.1/24"
      ],
      "mtu": 1280,
      "listen_port": 51820,
      "s1": 24,
      "s2": 24,
      "s3": 24,
      "s4": 24,
      "h1": "1",
      "h2": "2",
      "h3": "3",
      "h4": "4",
      "header_protection_key": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
      "random_trailers": true,
      "disable_cookies": true,
      "peers": [
        {
          "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
          "allowed_ips": [
            "10.10.0.2/32"
          ]
        },
        {
          "public_key": "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
          "allowed_ips": [
            "10.10.0.3/32"
          ]
        },
        {
          "public_key": "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=",
          "allowed_ips": [
            "10.10.0.4/32"
          ]
        }
      ]
    },
    {
      "type": "awg",
      "tag": "ru-warp",
      "private_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
      "address": [
        "172.16.0.2/32"
      ],
      "mtu": 1280,
      "jc": 4,
      "jmin": 40,
      "jmax": 70,
      "i1": "<b 0xc70000000108><r 8><b 0x0000><r 16>",
      "peers": [
        {
          "address": "162.159.192.5",
          "port": 2408,
          "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
          "allowed_ips": [
            "0.0.0.0/0",
            "::/0"
          ],
          "persistent_keepalive_interval": 25,
          "reserved": [225, 243, 217]
        }
      ]
    },
    {
      "type": "awg",
      "tag": "link-nl-direct",
      "detour": "ru-warp",
      "private_key": "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=",
      "address": [
        "10.20.0.2/32"
      ],
      "mtu": 1180,
      "peers": [
        {
          "address": "203.0.113.20",
          "port": 51820,
          "public_key": "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
          "allowed_ips": [
            "0.0.0.0/0",
            "::/0"
          ],
          "persistent_keepalive_interval": 25
        }
      ]
    },
    {
      "type": "awg",
      "tag": "link-nl-warp",
      "detour": "ru-warp",
      "private_key": "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=",
      "address": [
        "10.20.0.3/32"
      ],
      "mtu": 1180,
      "peers": [
        {
          "address": "203.0.113.20",
          "port": 51820,
          "public_key": "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
          "allowed_ips": [
            "0.0.0.0/0",
            "::/0"
          ],
          "persistent_keepalive_interval": 25
        }
      ]
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "default_domain_resolver": "dns-local",
    "rules": [
      {
        "inbound": [
          "ru-awg-in"
        ],
        "source_ip_cidr": [
          "10.10.0.2/32"
        ],
        "action": "route",
        "outbound": "ru-warp"
      },
      {
        "inbound": [
          "ru-awg-in"
        ],
        "source_ip_cidr": [
          "10.10.0.3/32"
        ],
        "action": "route",
        "outbound": "link-nl-direct"
      },
      {
        "inbound": [
          "ru-awg-in"
        ],
        "source_ip_cidr": [
          "10.10.0.4/32"
        ],
        "action": "route",
        "outbound": "link-nl-warp"
      },
      {
        "inbound": [
          "ru-awg-in"
        ],
        "action": "reject"
      }
    ],
    "final": "direct"
  }
}
```

### 5.2. `NL-VPS` (`nl-vps.json`)

```json
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "type": "local",
        "tag": "dns-local"
      }
    ],
    "final": "dns-local"
  },
  "endpoints": [
    {
      "type": "awg",
      "tag": "nl-awg-in",
      "private_key": "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
      "address": [
        "10.20.0.1/24"
      ],
      "mtu": 1180,
      "listen_port": 51820,
      "peers": [
        {
          "public_key": "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=",
          "allowed_ips": [
            "10.20.0.2/32"
          ]
        },
        {
          "public_key": "CgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgo=",
          "allowed_ips": [
            "10.20.0.3/32"
          ]
        }
      ]
    },
    {
      "type": "awg",
      "tag": "nl-warp",
      "private_key": "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=",
      "address": [
        "172.16.0.2/32",
        "2606:4700:110:8f03:9f49:7391:77c1:1e01/128"
      ],
      "mtu": 1280,
      "peers": [
        {
          "address": "162.159.192.5",
          "port": 2408,
          "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
          "allowed_ips": [
            "0.0.0.0/0",
            "::/0"
          ],
          "persistent_keepalive_interval": 25,
          "reserved": [225, 243, 217]
        }
      ]
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "default_domain_resolver": "dns-local",
    "rules": [
      {
        "inbound": [
          "nl-awg-in"
        ],
        "source_ip_cidr": [
          "10.20.0.2/32"
        ],
        "action": "route",
        "outbound": "direct"
      },
      {
        "inbound": [
          "nl-awg-in"
        ],
        "source_ip_cidr": [
          "10.20.0.3/32"
        ],
        "action": "route",
        "outbound": "nl-warp"
      },
      {
        "inbound": [
          "nl-awg-in"
        ],
        "action": "reject"
      }
    ],
    "final": "direct"
  }
}
```

### 5.3. Sample AWG 3.1 Client `.conf`

```ini
[Interface]
PrivateKey = <CLIENT_PRIVATE_KEY_BASE64>
Address = 10.10.0.4/32
DNS = 1.1.1.1, 8.8.8.8
MTU = 1140
Jc = 4
Jmin = 40
Jmax = 70
S1 = 24
S2 = 24
S3 = 24
S4 = 24
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc70000000108><r 8><b 0x0000><r 16>
HeaderProtectionKey = BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=
ContentPaddingAddition = 0-32
RekeyAfterTime = 110-125
RekeyTimeout = 4-6
RejectAfterTime = 175-185
KeepaliveTimeout = 9-12
MaxHandshakeAttempts = 18-22
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = <RU_VPS_INBOUND_PUBLIC_KEY_BASE64>
Endpoint = <RU_VPS_IP>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```
