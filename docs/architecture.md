# `u-vpnet` Architecture: State Model, CLI, and Implementation Plan

## 1. Architectural Overview

`u-vpnet` is a cross-platform Go CLI for declaratively managing a network of VPN servers around a single source-of-truth state file (`network.json`).

`u-vpnet` targets **`albrys-klanky/u-sing-box` exclusively** (`feat/amneziawg-3.1`, based on `sing-box 1.14.9`). There is no multi-platform proxy engine abstraction. All generated server configurations use **`"type": "awg"` exclusively** (`"type": "wireguard"` is never emitted; plain WireGuard is compiled as `"type": "awg"` with obfuscation disabled).

```
network.json (0600, atomic write, optional encryption)
      │
      ▼
┌───────────────────────────────────────────────────────────┐
│ Pure Core (zero network/SSH deps)                         │
│  state ──► validator ──► compiler/usingbox (u-sing-box)   │
│  crypto    awg (3.1 presets / .conf parser / QR export)   │
└───────────────────────────────┬───────────────────────────┘
                                │ deterministic u-sing-box JSON + SHA-256
                                ▼
┌───────────────────────────────────────────────────────────┐
│ Effects & Adapters                                        │
│  binary (u-sing-box)    │  sshclient (strict host pin)    │
│  warp (native API)      │  ops (OS + deploy/diff/sync)    │
└───────────────────────────────────────────────────────────┘
```

### `u-sing-box` Compiler & Binary Provider

The compiler and binary provider target `u-sing-box` directly without multi-engine dispatch or registry indirection:

- `internal/compiler/usingbox`: deterministic `u-sing-box` JSON compiler (`CompileServer`, `ValidateCapabilities`) plus secret redaction helpers.
- `internal/binary`: `u-sing-box` binary resolver (`Resolve`) supporting prebuilt `--binary`, verified GitHub Releases (`SHA256SUMS`), and local static cross-compilation (`CGO_ENABLED=0`).

---

## 2. `network.json` Schema (`schema_version: 1`)

Logical entities (`inbounds`, `outbounds`, `routes`, `clients`) are stored in `network.json`, and `internal/compiler/usingbox` compiles each server's slice of the graph into `u-sing-box` `endpoints[]` (exclusively `"type": "awg"`) + `outbounds: [{"type": "direct"}]` + `route` + `dns`.

```json
{
  "schema_version": 1,
  "network_name": "main-vpn",
  "engine": {
    "type": "u-sing-box",
    "ref": "feat/amneziawg-3.1",
    "commit": "c6a5c16cf42b9d086c8e090331c082b4281ce626"
  },
  "defaults": {
    "dns": ["1.1.1.1", "8.8.8.8"],
    "warp_mtu": 1280,
    "link_mtu": 1180,
    "client_mtu_single_hop": 1220,
    "client_mtu_multi_hop": 1140
  },
  "servers": [
    {
      "id": "ru-vps",
      "role": "entry",
      "host": "198.51.100.10",
      "ssh": {
        "port": 22,
        "user": "ubuntu",
        "key_path": "~/.ssh/id_ed25519",
        "host_key_fingerprint": "SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "proxy_jump": "",
        "socks5_proxy": ""
      },
      "inbounds": [
        {
          "id": "ru-awg-in",
          "obfuscation_mode": "awg31",
          "listen_port": 51820,
          "subnet": "10.10.0.0/24",
          "address": "10.10.0.1/24",
          "mtu": 1280,
          "private_key": "<base64>",
          "public_key": "<base64>",
          "awg": {
            "s1": 24, "s2": 24, "s3": 24, "s4": 24,
            "h1": "1", "h2": "2", "h3": "3", "h4": "4",
            "header_protection_key": "<base64>",
            "random_trailers": true,
            "disable_cookies": true,
            "client_defaults": {
              "jc": 4, "jmin": 40, "jmax": 70,
              "i1": "<b 0xc70000000108><r 8><b 0x0000><r 16>",
              "content_padding_addition": "0-32",
              "rekey_after_time": "110-125",
              "rekey_timeout": "4-6",
              "reject_after_time": "175-185",
              "keepalive_timeout": "9-12",
              "max_handshake_attempts": "18-22"
            }
          }
        }
      ],
      "outbounds": [
        {
          "id": "ru-warp",
          "kind": "warp",
          "obfuscation_mode": "client_only",
          "detour": "",
          "mtu": 1280,
          "private_key": "<base64>",
          "public_key": "<base64>",
          "address": ["172.16.0.2/32"],
          "peer": {
            "address": "162.159.192.5",
            "port": 2408,
            "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive": 25,
            "reserved": [225, 243, 217]
          },
          "awg_client": {
            "jc": 4, "jmin": 40, "jmax": 70,
            "i1": "<b 0xc70000000108><r 8><b 0x0000><r 16>"
          },
          "warp_meta": {
            "account_id": "<uuid>",
            "token": "<uuid>",
            "client_id": "4fPZ",
            "created_at": "2026-12-15T11:50:00Z"
          }
        },
        {
          "id": "link-nl-direct",
          "kind": "server_link",
          "obfuscation_mode": "plain",
          "detour": "ru-warp",
          "mtu": 1180,
          "target_server_id": "nl-vps",
          "target_inbound_id": "nl-awg-in",
          "private_key": "<base64>",
          "public_key": "<base64>",
          "address": ["10.20.0.2/32"],
          "persistent_keepalive": 25
        },
        {
          "id": "link-nl-warp",
          "kind": "server_link",
          "obfuscation_mode": "plain",
          "detour": "ru-warp",
          "mtu": 1180,
          "target_server_id": "nl-vps",
          "target_inbound_id": "nl-awg-in",
          "private_key": "<base64>",
          "public_key": "<base64>",
          "address": ["10.20.0.3/32"],
          "persistent_keepalive": 25
        }
      ],
      "routes": [
        {
          "id": "r-ru-warp",
          "inbound_id": "ru-awg-in",
          "match_profiles": ["warp"],
          "source_ip_cidrs": [],
          "target_outbound": "ru-warp"
        },
        {
          "id": "r-nl-direct",
          "inbound_id": "ru-awg-in",
          "match_profiles": ["nl-direct"],
          "source_ip_cidrs": [],
          "target_outbound": "link-nl-direct"
        },
        {
          "id": "r-nl-warp",
          "inbound_id": "ru-awg-in",
          "match_profiles": ["nl-warp"],
          "source_ip_cidrs": [],
          "target_outbound": "link-nl-warp"
        }
      ]
    },
    {
      "id": "nl-vps",
      "role": "exit",
      "host": "203.0.113.20",
      "ssh": {
        "port": 22,
        "user": "ubuntu",
        "key_path": "~/.ssh/id_ed25519",
        "host_key_fingerprint": "SHA256:yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"
      },
      "inbounds": [
        {
          "id": "nl-awg-in",
          "obfuscation_mode": "plain",
          "listen_port": 51820,
          "subnet": "10.20.0.0/24",
          "address": "10.20.0.1/24",
          "mtu": 1180,
          "private_key": "<base64>",
          "public_key": "<base64>"
        }
      ],
      "outbounds": [
        {
          "id": "nl-warp",
          "kind": "warp",
          "obfuscation_mode": "plain",
          "mtu": 1280,
          "private_key": "<base64>",
          "public_key": "<base64>",
          "address": ["172.16.0.2/32", "2606:4700:110:8f03:9f49:7391:77c1:1e01/128"],
          "peer": {
            "address": "162.159.192.5",
            "port": 2408,
            "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive": 25,
            "reserved": [225, 243, 217]
          },
          "warp_meta": {
            "account_id": "<uuid-2>",
            "token": "<uuid-2>",
            "client_id": "4fPZ",
            "created_at": "2026-12-15T11:51:00Z"
          }
        }
      ],
      "routes": [
        {
          "id": "nl-r-direct",
          "inbound_id": "nl-awg-in",
          "source_ip_cidrs": ["10.20.0.2/32"],
          "target_outbound": "direct"
        },
        {
          "id": "nl-r-warp",
          "inbound_id": "nl-awg-in",
          "source_ip_cidrs": ["10.20.0.3/32"],
          "target_outbound": "nl-warp"
        }
      ]
    }
  ],
  "clients": [
    {
      "id": "alice-warp",
      "user": "alice",
      "profile": "warp",
      "server_id": "ru-vps",
      "inbound_id": "ru-awg-in",
      "address": "10.10.0.2/32",
      "mtu": 1220,
      "private_key": "<base64>",
      "public_key": "<base64>",
      "revoked": false
    },
    {
      "id": "alice-nl-direct",
      "user": "alice",
      "profile": "nl-direct",
      "server_id": "ru-vps",
      "inbound_id": "ru-awg-in",
      "address": "10.10.0.3/32",
      "mtu": 1140,
      "private_key": "<base64>",
      "public_key": "<base64>",
      "revoked": false
    },
    {
      "id": "alice-nl-warp",
      "user": "alice",
      "profile": "nl-warp",
      "server_id": "ru-vps",
      "inbound_id": "ru-awg-in",
      "address": "10.10.0.4/32",
      "mtu": 1140,
      "private_key": "<base64>",
      "public_key": "<base64>",
      "revoked": false
    }
  ]
}
```

### Key Schema Decisions
- **Unified `awg` endpoint with three obfuscation modes (`obfuscation_mode`):**
  - `"awg31"` — full server + client AWG 3.1 obfuscation (`S1..S4 >= 12`, `H1..H4`, `HeaderProtectionKey`, `RandomTrailers`, `DisableCookies`, client `Jc/Jmin/Jmax/I1..I5`, `ContentPaddingAddition`, timings).
  - `"client_only"` — client-side obfuscation over plain WireGuard (for WARP/Proton in DPI-filtered networks: `Jc/Jmin/Jmax/I1..I5` + `reserved`, without `S1..S4`/`H1..H4`/`HeaderProtectionKey`/`RandomTrailers`).
  - `"plain"` — obfuscation disabled (plain WireGuard on top of `"type": "awg"`).
- **Routing profiles (`match_profiles`):** a single user (`alice`) receives 3 profiles (`warp`, `nl-direct`, `nl-warp`), each with a unique `/32` IP from IPAM; the compiler aggregates active profile addresses into `source_ip_cidr`.
- **Automatic `server_link` peer sync:** when compiling `nl-vps`, the compiler automatically injects the public keys and `/32` IPs of all incoming `server_link` outbounds into `nl-awg-in`'s `peers[]`—eliminating peer drift between servers.

---

## 3. CLI Command Tree (`u-vpnet`)

Global flags: `--state <path>` (default `./network.json`), `--json`, `--show-secrets`.

```text
u-vpnet
├── init [--name <name>]
├── validate
├── graph [--format ascii|dot]
├── doctor [--server <id>]
│
├── server
│   ├── add <id> --host <ip> --user <user> --fingerprint <SHA256:...> [--port 22] [--key-path ...] [--proxy-jump ...] [--socks5 ...]
│   ├── list
│   ├── remove <id>
│   ├── status [<id>|--all]
│   ├── updates check [<id>|--all]
│   ├── updates apply <id> [--autoremove] [--auto-reboot]
│   └── reboot <id> [--wait-timeout 5m]
│
├── inbound
│   ├── add <server-id> <inbound-id> --port <udp> --subnet <cidr> [--mtu 1280] [--mode awg31|plain] [--preset rf-strict|rf-balanced]
│   ├── list [<server-id>]
│   └── remove <server-id> <inbound-id>
│
├── outbound
│   ├── generate-warp <server-id> <outbound-id> [--obfuscate] [--endpoint <ip:port>] [--proxy <url>] [--via-server <id>] [--probe]
│   ├── import <server-id> <outbound-id> --from <file.conf> --kind warp|proton|amnezia|custom [--obfuscate] [--endpoint <ip:port>] [--detour <id>]
│   ├── add-link <from-server> <outbound-id> --to-server <id> --to-inbound <id> [--detour <id>] [--mtu <n>] [--mode plain|awg31]
│   ├── list [<server-id>]
│   └── remove <server-id> <outbound-id>
│
├── route
│   ├── add <server-id> <route-id> --inbound <id> (--profile <name>... | --source-cidr <cidr>...) --outbound <id|direct>
│   ├── list [<server-id>]
│   └── remove <server-id> <route-id>
│
├── client
│   ├── add <user> --server <id> --inbound <id> --profile <name> [--mtu <n>] [--psk]
│   ├── add-bundle <user> --server <id> --inbound <id> --profiles warp,nl-direct,nl-warp
│   ├── list [--user <name>] [--server <id>]
│   ├── export <client-id|--user <name>> [--out-dir ./out] [--qr]
│   └── revoke <client-id>
│
├── proxy
│   ├── render <server-id> [--out <file.json>]
│   ├── deploy <server-id> [--binary <path>] [--skip-ufw] [--sysctl]
│   ├── diff [<server-id>|--all]
│   └── sync [<server-id>|--all]
│
└── state
    ├── encrypt
    └── decrypt
```

---

## 4. Implementation Plan (Phases 1–6)

### Phase 1 — Foundation and Pure State Core
- Initialize Go module (`go.mod`, `cmd/u-vpnet`, `internal/...`, `Makefile` with cross-compilation for macOS/Linux/Windows).
- `internal/state`: `network.json` schema, atomic read/write (`0600`, `tmp + fsync + .bak + rename`), IPAM.
- `internal/crypto`: X25519 keygen, PSK, `HeaderProtectionKey`, SHA-256, SSH fingerprint validation.
- `internal/validator`: full graph invariant checks (unique IDs/ports/IPs/keys, acyclic `detour` and `server_link` and `proxy_jump` graphs, AWG 3.1 rules `S1..S4 >= 12` with `HeaderProtectionKey`, non-overlapping `H1..H4`, strict CPS syntax `<b>`/`<t>`/`<r>`/`<rc>`/`<rd>`, `reserved` compatibility only without wire-mutating fields, cascading MTU, unique WARP accounts, `detour` + `listen_port` exclusion).
- CLI: `init`, `validate`, `graph` + comprehensive unit tests (`go test -race ./...`).

### Phase 2 — AWG 3.1, Provider Parser, and `u-sing-box` Compiler
- `internal/awg`: AWG 3.1 DPI-evasion presets (`rf-strict`, `rf-balanced`, `warp-obfuscate`), `.conf` parser (Cloudflare WARP / Proton VPN / Amnezia Premium), client `.conf` exporter (`on`/`off` booleans, PascalCase) + terminal and PNG QR codes (`go-qrcode`).
- `internal/compiler` + `internal/compiler/usingbox`: deterministic compilation to `"type": "awg"` (exclusively) for `RU-VPS`, `NL-VPS`, and arbitrary graphs.
- CLI: `inbound`, `outbound` (`import`, `add-link`), `route`, `client`, `proxy render`.
- Acceptance-case tests + automatic verification via `u-sing-box check`.

### Phase 3 — Secure SSH/SFTP and Ubuntu LTS OS Operations
- `internal/sshclient`: strict `HostKeyCallback` pinned to `SHA256:...`, `ssh-agent` / `key_path`, `ProxyJump` / SOCKS5, SFTP upload (`0600`), safe `sudo`.
- `internal/ops` (OS): `server add`, `status`, `updates check`, `updates apply` (`DEBIAN_FRONTEND=noninteractive apt-get`), `reboot` with boot verification.
- Integration tests against a local mock SSH/SFTP server (including a negative MitM host-key mismatch test).

### Phase 4 — `u-sing-box` Binary Resolver, Deploy, Drift Detection, and Safe Sync
- `internal/binary`: `u-sing-box` binary resolver with 3 modes:
  1. local static cross-compilation (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -tags with_gvisor,with_awg`, local cache + SHA-256, pinned `u-sing-box` commit);
  2. local prebuilt binary (`--binary`);
  3. downloading from `albrys-klanky/u-sing-box` GitHub Releases with `SHA256SUMS` verification.
- `internal/ops` (proxy): `proxy deploy` (binary install, hardened systemd unit, optional `ufw` UDP-only port allowlist without touching SSH, optional `sysctl` UDP buffers), `proxy diff` (SHA-256 + secret-redacted unified diff), `proxy sync` (`tmp 0600` -> `u-sing-box check` -> `backup` -> atomic `mv` -> `restart` -> healthcheck -> auto-rollback).

### Phase 5 — Native Cloudflare WARP API and High-Level Workflows
- `internal/warp`: native registration (`POST /v0a2158/reg` + `PATCH /v0a2158/reg/{id}` with `warp_enabled: true`), `client_id` -> 3-byte `reserved` decoding, `--proxy` and `--via-server <id>`, `--endpoint` override, optional `--probe` of reachable WARP IP:port endpoints from the target VPS.
- `outbound generate-warp`, `outbound import --obfuscate`, `client add-bundle`, `client export --qr`, `client revoke`.

### Phase 6 — Hardening, Diagnostics, and Documentation
- Optional at-rest encryption of `network.json` (Argon2id + AES-256-GCM, `state encrypt`/`decrypt`).
- `doctor` diagnostics (OS, systemd, UDP ports, MTU, config drift).
- Complete `README.md` with a step-by-step Acceptance Case walkthrough (`RU-VPS -> RU-WARP -> NL-VPS -> NL-WARP`).
- Final `go test -race ./...` run and 5-platform static cross-compilation.
