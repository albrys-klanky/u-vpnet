# Спецификация JSON-конфигурации движка (`u-sing-box` — основной; `amnezia-box` — аудит)

> **Принятое решение (Фаза 0):**
> - **Основной движок:** `github.com/albrys-klanky/u-sing-box` (ветка `feat/amneziawg-3.1`, коммит `c6a5c16cf42b9d086c8e090331c082b4281ce626`, PR #2)
> - **Upstream-база:** `sing-box 1.14.9`, `go 1.26.0`, `github.com/albrys-klanky/u-wireguard-go v0.0.8-0.20261214164431-c850776d190d`
> - **Сборка:** `CGO_ENABLED=0 GOOS=linux GOARCH=amd64`, минимальные теги `with_gvisor,with_awg` (или полный набор из `scripts/build-awg-linux-amd64.sh` с `+with_awg`)
> - **Единый тип эндпоинта:** во всей сети используется **только `"type": "awg"`** (`"type": "wireguard"` **не используется**; чистый WireGuard реализуется как `"type": "awg"` с отключённой обфускацией).

---

## 1. Почему отклонён стоковый `amnezia-vpn/amnezia-box v1.260910.0` (аудит Фазы 0)

Проверка исходников `amnezia-vpn/amnezia-box` (`v1.260910.0`, `1672448`, `amneziawg-go/v3 v3.1.20260828`) и живые запуски выявили 4 критических дефекта в его реализации `"type": "awg"`:

1. **Игнорирование `listen_port`:** `transport/awg/bind.go:33-85` передаёт порт в `DefaultDialer.ListenPacket`, но `common/dialer/default.go:302-312` игнорирует `destination.Port` и открывает эфемерный порт.
2. **Отсутствие inbound-маршрутизации:** `Endpoint.NewConnectionEx` / `NewPacketConnectionEx` (`protocol/awg/endpoint.go:217-259`) не подключены; `transport/awg/tun_network.go:24` использует клиентский `netstack.CreateNetTUN` без gVisor `NewTCPForwarder`/`NewUDPForwarder`.
3. **Сломанный `detour`:** `awg -> detour -> wireguard` падает с `SIGSEGV` (`b.ctx == nil` в `transport/awg/bind.go:27-34`), `awg -> detour -> awg` падает при старте (`connect udp [::]:0: no route to host`).
4. **Ограничения клиента:** нет поля `reserved` в `AwgPeerOptions`, `RemoteIsDomain: false` (не резолвит домены), `useIntegratedTun` в camelCase без `omitempty`, ключ `preshared_key` (слитно).

---

## 2. Схема `"type": "awg"` в `u-sing-box` (`option/awg.go`, `protocol/awg/endpoint.go`, `transport/awg/endpoint.go`)

`u-sing-box` реализует полноценный двусторонний `sing-box 1.14.9` endpoint (`C.TypeAWG = "awg"`):
- `transport/awg/device_stack.go`: gVisor stack с `NewTCPForwarder`, `NewUDPForwarder`, `NewICMPForwarder` и `Handler: ep` -> полноценный серверный inbound с `metadata.Source` и `source_ip_cidr`.
- `transport/awg/endpoint.go:468-503`: прямой режим использует `conn.NewStdNetBind` (точный `listen_port`), режим `detour` использует `ClientBind` -> полноценный вложенный `awg -> detour -> awg`.
- `protocol/awg/endpoint.go:61-63`: жёсткая проверка конфликта `listen_port` и `detour`.
- `transport/awg/endpoint.go:108-116`: `peers[].reserved` (`[3]uint8`) поддерживается нативно и **совместим с клиентской обфускацией (`jc`, `jmin`, `jmax`, `i1..i5`, тайминги)**, запрещён только совместно с wire-мутацией (`s1..s4 > 0`, кастомные `h1..h4`, `header_protection_key`, `random_trailers`).

### 2.1. Поля `AWGEndpointOptions` (`option/awg.go:17-58`)

| JSON-поле | Go-тип | Обязательно | Примечания |
|---|---|---|---|
| `type` | `string` | да | Всегда `"awg"` |
| `tag` | `string` | да | Уникальный тег эндпоинта |
| `system` | `bool` | нет | По умолчанию `false` (опускать -> userspace gVisor stack) |
| `name` | `string` | нет | Имя интерфейса (только при `system: true`) |
| `private_key` | `string` | да | 32-byte X25519 ключ в Base64 |
| `address` | `[]string` | да | Список CIDR (`["10.10.0.1/24"]`, `["172.16.0.2/32"]`) |
| `mtu` | `uint32` | нет | Если `0`: `1408` (или `max(1280, 1408-s4)`). Задаём явно по каскаду: WARP `1280`, link поверх WARP `1180` |
| `listen_port` | `uint16` | нет | UDP-порт сервера; запрещён одновременно с `detour` |
| `detour` | `string` | нет | Из `DialerOptions` — тег родительского `awg`-эндпоинта |
| `domain_resolver` | `string\|obj` | нет | Из `DialerOptions` — DNS-резолвер, если `peers[].address` домен |
| `udp_timeout` | `string` | нет | Таймаут NAT UDP (напр. `"5m"`) |
| `workers` | `int` | нет | Число воркеров шифрования |
| `jc` | `uint16` | нет | Число junk-пакетов перед handshake (клиентская опция, рек. `4-12`) |
| `jmin`, `jmax` | `uint16` | нет | Размеры junk-пакетов: `jmin <= jmax`, если `jc > 0` то `jmax > 0`, `jmax <= MaxMessageSize - overhead` |
| `s1`, `s2`, `s3`, `s4` | `uint16` | нет | Серверный префикс-паддинг. При `header_protection_key != ""` **все четыре обязаны быть `>= 12`** (`transport/awg/endpoint.go:257-262`). Для чистого WG опускать (`0`) |
| `h1`, `h2`, `h3`, `h4` | `*AWGUint32Range` | нет | JSON-число (`1`) или строка (`"1"`, `"100-200"`). Не должны содержать `0` и не должны пересекаться (`endpoint.go:199-235`). При `header_protection_key + random_trailers` рекомендуется `"1"`, `"2"`, `"3"`, `"4"` |
| `i1`..`i5` | `string` | нет | CPS-сигнатуры перед handshake (клиентская опция). Валидатор `u-sing-box` (`transport/awg/endpoint.go:422-442`) допускает **строго**: `<b 0x...>` (чётное число hex), `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` в `1..1000`). **Теги `<c>`, `<d>`, `<ds>`, `<dz>` отвергаются!** |
| `header_protection_key` | `string` | нет | 32-byte ChaCha20 ключ в Base64 (не все нули; серверная опция, должна совпадать на обеих сторонах) |
| `content_padding_addition` | `*AWGUint16Range` | нет | Число или `"min-max"` (клиентская опция; рек. на обеих сторонах в AWG-туннелях) |
| `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts` | `*AWGUint16Range` | нет | Число, `"min-max"` или `"(off)"` |
| `random_trailers` | `bool` | нет | Серверная опция; должна совпадать на клиенте и сервере. Рекомендуется `s1 == s2 == s3 == s4 >= 12` и точечные `h1..h4 = "1".."4"` |
| `disable_cookies` | `bool` | нет | Серверная опция; отключает Cookie Reply под нагрузкой |
| `peers` | `[]AWGPeer` | нет | Список пиров |

### 2.2. Поля `AWGPeer` (`option/awg.go:60-68`)

| JSON-поле | Go-тип | Примечания |
|---|---|---|
| `address` | `string` | IP-адрес или домен (пусто для входящих клиентских пиров) |
| `port` | `uint16` | Порт удалённого пира (0 для входящих клиентских пиров) |
| `public_key` | `string` | Base64 X25519 публичный ключ (32 байта) |
| `pre_shared_key` | `string` | **С подчёркиванием** (`pre_shared_key`), Base64 32 байта |
| `allowed_ips` | `[]string` | Список CIDR (обязателен для каждого пира) |
| `persistent_keepalive_interval` | `*AWGUint16Range` | Число (`25`) или диапазон (`"20-30"`) |
| `reserved` | `[]uint8` | Ровно 3 байта (`[225, 243, 217]`) для Cloudflare WARP; разрешено в чистом WG и при клиентской обфускации (`jc`/`jmin`/`jmax`/`i1..i5`), запрещено при `s1..s4`/`h1..h4`/`header_protection_key`/`random_trailers` |

### 2.3. Режимы `"type": "awg"`

1. **Полный AWG 3.1 (сервер + клиенты, `ru-awg-in`):** `s1..s4 >= 12` (равные), `h1..h4 = "1".."4"`, `header_protection_key`, `random_trailers: true`, `disable_cookies: true`; на клиентах дополнительно `jc`, `jmin`, `jmax`, `i1`, `content_padding_addition`, рандомизированные тайминги.
2. **Чистый WG + клиентская обфускация AWG (`ru-warp`):** `s1..s4`, `h1..h4`, `header_protection_key`, `random_trailers`, `disable_cookies` **опущены**; заданы `jc`, `jmin`, `jmax`, `i1` (QUIC/DNS CPS без `<c>`) и `peers[0].reserved`.
3. **Чистый WG (обфускация полностью отключена: `link-nl-direct`, `link-nl-warp`, `nl-awg-in`, `nl-warp`):** все параметры обфускации опущены; опционально `peers[0].reserved` (для `nl-warp`).

---

## 3. Секции `outbounds[]`, `dns` и `route` (`sing-box 1.14.9`)

- `outbounds`: `[{"type": "direct", "tag": "direct"}]`.
- `dns`: типизированные серверы (`{"type": "local", "tag": "dns-local"}`, `{"type": "udp", "tag": "dns-warp", "server": "1.1.1.1", "detour": "ru-warp"}`).
- `route`: `default_domain_resolver: "dns-local"`, правила с `inbound`, `source_ip_cidr`, `action: "route"` / `action: "reject"` (catch-all `reject` в конце правил каждого inbound для исключения утечки трафика напрямую).
- Компилятор всегда упорядочивает `endpoints[]` детерминированно (провайдеры `detour` раньше зависимых, затем сортировка по тегу).

---

## 4. Формат клиентского `.conf` AWG 3.1 (`amneziawg-tools/src/config.c`)

- Все AWG 3.1 параметры пишутся в секции `[Interface]` в **PascalCase**.
- Булевые `RandomTrailers` и `DisableCookies` сериализуются строго как **`on` / `off`** (парсер `config.c` не принимает `true`/`false`).
- В `[Peer]`: `PublicKey`, `PresharedKey` (опц.), `Endpoint`, `AllowedIPs`, `PersistentKeepalive`.

---

## 5. Эталонные конфиги Acceptance Case (100% `"type": "awg"`, верифицированы `u-sing-box check` и `run`)

Оба конфига ниже прошли `u-sing-box check` (версия `1.14.9-u-awg3.1`, теги `with_gvisor,with_awg`, 0 ошибок, 0 предупреждений) и чистый запуск `u-sing-box run` за `0.01s` (оба `link-nl-*` установили `outbound packet connection to 203.0.113.20:51820` через `endpoint/awg[ru-warp]`).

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

### 5.3. Пример клиентского `.conf` AWG 3.1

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
