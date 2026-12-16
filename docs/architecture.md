# Архитектура `awgmesh`: модель состояния, CLI и план реализации

## 1. Архитектурный обзор

`awgmesh` — кроссплатформенная CLI-утилита на Go для декларативного управления сетью VPN-серверов вокруг единого файла состояния `network.json` (Single Source of Truth).

По результатам Фазы 0 **основным прокси-движком выбран `albrys-klanky/u-sing-box`** (`feat/amneziawg-3.1`, база `sing-box 1.14.9`), с полным сохранением изоляции за интерфейсами `EngineCompiler` и `BinaryProvider`. Во всех сгенерированных конфигах используется **только `"type": "awg"`** (`"type": "wireguard"` не используется; чистый WireGuard — это `"type": "awg"` с отключённой обфускацией).

```
network.json (0600, atomic write, optional encryption)
      │
      ▼
┌───────────────────────────────────────────────────────────┐
│ Pure Core (zero network/SSH deps)                         │
│  state ──► validator ──► compiler.EngineCompiler          │
│  crypto    awg (3.1 presets / .conf parser / QR export)   │
└───────────────────────────────┬───────────────────────────┘
                                │ deterministic server config JSON + SHA-256
                                ▼
┌───────────────────────────────────────────────────────────┐
│ Effects & Adapters                                        │
│  binary.BinaryProvider  │  sshclient (strict host pin)    │
│  warp (native API)      │  ops (OS + deploy/diff/sync)    │
└───────────────────────────────────────────────────────────┘
```

### Изоляция движка

```go
type EngineCompiler interface {
    Name() string // "u-sing-box" (primary), extensible for future engines
    CompileServer(net *state.Network, serverID string) ([]byte, error)
    ValidateCapabilities(net *state.Network, serverID string) []ValidationIssue
}

type BinaryProvider interface {
    Name() string
    Resolve(ctx context.Context, target Platform, version string) (Artifact, error)
}
```

---

## 2. Схема `network.json` (`schema_version: 1`)

Логические сущности `inbounds`, `outbounds`, `routes`, `clients` сохраняются в `network.json`, а компилятор `internal/compiler/usingbox` транслирует часть графа конкретного сервера в `endpoints[]` (исключительно `"type": "awg"`) + `outbounds: [{"type": "direct"}]` + `route` + `dns`.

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

### Ключевые решения схемы
- **Единый протокол `awg` с тремя режимами обфускации (`obfuscation_mode`):**
  - `"awg31"` — полная серверная+клиентская обфускация AWG 3.1 (`S1..S4 >= 12`, `H1..H4`, `HeaderProtectionKey`, `RandomTrailers`, `DisableCookies`, клиентские `Jc/Jmin/Jmax/I1..I5`, `ContentPaddingAddition`, тайминги).
  - `"client_only"` — клиентская обфускация поверх чистого WG (для WARP/Proton в РФ: `Jc/Jmin/Jmax/I1..I5` + `reserved`, без `S1..S4`/`H1..H4`/`HeaderProtectionKey`/`RandomTrailers`).
  - `"plain"` — обфускация отключена (чистый WireGuard поверх `"type": "awg"`).
- **Профили маршрутизации (`match_profiles`):** один пользователь (`alice`) получает 3 профиля (`warp`, `nl-direct`, `nl-warp`) с уникальными `/32` из IPAM; компилятор собирает активные адреса профиля в `source_ip_cidr`.
- **Автосинхронизация `server_link`:** при компиляции `nl-vps` компилятор сам добавляет публичные ключи и `/32` IP всех входящих `server_link` в `peers[]` его `nl-awg-in` — рассинхронизация невозможна.

---

## 3. Структура CLI-команд (`awgmesh`)

Глобальные флаги: `--state <path>` (по умолчанию `./network.json`), `--json`, `--show-secrets`.

```text
awgmesh
├── init [--name <name>] [--engine u-sing-box]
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
│   ├── updates apply <id> [--auto-reboot]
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
│   ├── add-link <from-server> <outbound-id> --to-server <id> --to-inbound <id> [--detour <id>] [--mtu 1180] [--mode plain|awg31]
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

## 4. Уточнённый план реализации (Фазы 1–6)

### Фаза 1 — Фундамент и чистое ядро состояния
- Инициализация Go-модуля (`go.mod`, `cmd/awgmesh`, `internal/...`, `Makefile` с кросс-сборкой под macOS/Linux/Windows).
- `internal/state`: схема `network.json`, атомарное чтение/запись (`0600`, `tmp + fsync + .bak + rename`), IPAM.
- `internal/crypto`: X25519 keygen, PSK, `HeaderProtectionKey`, SHA-256, валидация SSH-фингерпринтов.
- `internal/validator`: проверка всех инвариантов графа (уникальность ID/портов/IP/ключей, отсутствие циклов `detour` и `server_link`, правила AWG 3.1 `S1..S4 >= 12` при `HeaderProtectionKey`, непересечение `H1..H4`, строгий синтаксис CPS-тегов `<b>`/`<t>`/`<r>`/`<rc>`/`<rd>`, совместимость `reserved` только при отсутствии wire-мутаций, каскадный MTU, запрет повторного использования WARP-аккаунта, запрет `detour`+`listen_port`).
- CLI: `init`, `validate`, `graph` + полные unit-тесты (`go test -race ./...`).

### Фаза 2 — AWG 3.1, парсер провайдеров и компилятор `u-sing-box`
- `internal/awg`: пресеты AWG 3.1 под DPI в РФ (`rf-strict`, `rf-balanced`, `warp-obfuscate`), парсер `.conf` (Cloudflare WARP / Proton VPN / Amnezia Premium), экспорт клиентских `.conf` (`on`/`off` для булевых, PascalCase) + терминальный и PNG QR-код (`go-qrcode`).
- `internal/compiler` + `internal/compiler/usingbox`: интерфейс `EngineCompiler`, детерминированная компиляция в `"type": "awg"` (исключительно!) для `RU-VPS`, `NL-VPS` и произвольных графов.
- CLI: `inbound`, `outbound` (`import`, `add-link`), `route`, `client`, `proxy render`.
- Golden-тесты Acceptance Case + автоматическая валидация через `u-sing-box check`.

### Фаза 3 — Безопасный SSH/SFTP и управление ОС Ubuntu LTS
- `internal/sshclient`: строгий `HostKeyCallback` по `SHA256:...`, `ssh-agent` / `key_path`, `ProxyJump` / SOCKS5, SFTP-загрузка (`0600`), аккуратный `sudo`.
- `internal/ops` (ОС): `server add`, `status`, `updates check`, `updates apply` (`DEBIAN_FRONTEND=noninteractive apt-get`), `reboot` с ожиданием возврата.
- Интеграционные тесты на локальном mock SSH/SFTP сервере (включая негативный тест на блокировку MitM).

### Фаза 4 — `BinaryProvider`, деплой, drift detection и безопасный sync
- `internal/binary`: интерфейс `BinaryProvider` с 3 режимами для `u-sing-box`:
  1. локальная кросс-компиляция (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -tags with_gvisor,with_awg`, кэш + SHA-256, пиннинг коммита `u-sing-box`);
  2. локальный предсобранный бинарник (`--binary`);
  3. скачивание из GitHub Releases `albrys-klanky/u-sing-box` с проверкой `SHA256SUMS` (как только выйдут релизы `v*-u.*` по PR #12).
- `internal/ops` (прокси): `proxy deploy` (установка бинарника, systemd unit с hardening, опционально `ufw` только на нужные UDP-порты без касания SSH и `sysctl` UDP-буферы), `proxy diff` (SHA-256 + unified diff с маскированием секретов), `proxy sync` (`tmp 0600` -> `u-sing-box check` -> `backup` -> `mv` -> `restart` -> healthcheck -> auto-rollback).

### Фаза 5 — Нативный Cloudflare WARP API и высокоуровневые потоки
- `internal/warp`: нативная регистрация (`POST /v0a2158/reg` + `PATCH /v0a2158/reg/{id}` с `warp_enabled: true`), декодирование `client_id` -> 3-байтный `reserved`, `--proxy` и `--via-server <id>`, переопределение `endpoint`, опциональный `probe` доступных WARP IP:port с целевого VPS.
- `outbound generate-warp`, `outbound import --obfuscate`, `client add-bundle`, `client export --qr`, `client revoke`.

### Фаза 6 — Hardening, диагностика и документация
- Опциональное шифрование `network.json` (Argon2id + AES-256-GCM / `age`, `state encrypt`/`decrypt`).
- `doctor` / `diagnose` (проверка ОС, systemd, UDP-портов, MTU, доступности WARP endpoint, дрейфа конфигов).
- Полный `README.md` с пошаговым примером Acceptance Case (`RU-VPS -> RU-WARP -> NL-VPS -> NL-WARP`) и гайдом по добавлению новых адаптеров движка.
- Финальный прогон `go test -race ./...` и кроссплатформенная сборка.
