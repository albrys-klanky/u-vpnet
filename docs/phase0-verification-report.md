# Отчёт верификации — Фаза 0 (Verification Spike)

> **Проверенные исходники и живые прогоны:**
> - **Аудит `amnezia-vpn/amnezia-box`:** релиз `v1.260910.0` (коммит `1672448`, `sing-box 1.12.x`, `amneziawg-go/v3 v3.1.20260828`) — собран на `go1.25.5`, выявлены критические блокеры для серверного режима и `detour`.
> - **Верификация `albrys-klanky/u-sing-box` (выбран основным движком):** ветка `feat/amneziawg-3.1` (коммит `c6a5c16`, PR #2, `sing-box 1.14.9`, `u-wireguard-go v0.0.8-0.20261214164431-c850776d190d`) — собран статически (`CGO_ENABLED=0 -tags with_gvisor,with_awg`) на `go1.26.12`; эталонные конфиги Acceptance Case (100% `"type": "awg"`, без `"wireguard"`) прошли `check` и `run` с 0 ошибок.
> - **Протокол и клиентский `.conf`:** `amnezia-vpn/amneziawg-go` (`v3.1.20260828`) и `amnezia-vpn/amneziawg-tools` (`src/config.c`).
> - **Cloudflare WARP API:** живые запросы `POST` + `PATCH` к `https://api.cloudflareclient.com/v0a2158/reg`.

---

## Сводная таблица по 7 пунктам

| # | Пункт анализа | Статус | Ключевой вывод |
|---|---|---|---|
| 1 | `endpoints[]` в `amnezia-box` vs `u-sing-box` | **Требует корректировки -> переход на `u-sing-box`** | В стоковом `amnezia-box` `"type": "awg"` **не работает как серверный inbound**. В `u-sing-box` (`feat/amneziawg-3.1`) `"type": "awg"` — полноценный двусторонний endpoint, закрывающий все сценарии **без `"wireguard"`** |
| 2 | Разделение веток за вторым хопом (`NL-VPS`) | **Подтверждено** | Два `server_link` (`"type": "awg"` с отключённой обфускацией) + `source_ip_cidr` на `NL-VPS` (`nl-awg-in`) полностью работают |
| 3 | Вложенный трафик (`detour`) и каскадный MTU | **Требует корректировки (исправлено в `u-sing-box`)** | В `amnezia-box` `awg -> detour -> wg` падает с `SIGSEGV`, а `awg -> detour -> awg` падает при старте. В **`u-sing-box`** `awg -> detour -> awg` **работает нативно** |
| 4 | Релизы и `BinaryProvider` | **Подтверждено** | Релизы `amnezia-box` — `source-only` (`assets: []`). В `u-sing-box` релизов пока `0` (открыты PR #2 и PR #12 `SHA256SUMS` + SLSA) -> кросс-компиляция + `--binary` + будущий GitHub Releases |
| 5 | Специфика AWG 3.1 и чистый WG поверх `"awg"` | **Требует корректировки** | Тег `<c>` отсутствует и в `amneziawg-go v3.1`, и в `u-sing-box`; `ContentPaddingAddition` — client-side; в `.conf` булевые строго `on`/`off` |
| 6 | Нативная генерация Cloudflare WARP | **Подтверждено** | `POST /v0a2158/reg` + `PATCH /v0a2158/reg/{id}` (`warp_enabled: true`) -> HTTP 200; `client_id` -> 3 байта `reserved`, которые в `u-sing-box` работают в `"type": "awg"` даже вместе с `jc/jmin/jmax/i1` |
| 7 | Безопасность, надёжность, защита от lockout | **Подтверждено** | `check` не вызывает `box.Start()`, поэтому healthcheck + auto-rollback после `systemctl restart` строго обязательны |

---

## Детальный разбор каждого пункта

### 1. `endpoints[]` в `amnezia-box` vs `u-sing-box`
**Статус: Требует корректировки -> переход на `u-sing-box` с единым `"type": "awg"`**

#### Аудит стокового `amnezia-vpn/amnezia-box v1.260910.0` (сохранено для истории и обоснования отказа)
* **Критические дефекты стокового `"type": "awg"` в `amnezia-box` (почему он не может быть серверным inbound без патча):**
  1. **Игнорирование `listen_port`:** `protocol/awg/endpoint.go:47-52` передаёт `DefaultDialer` в `transport/awg/bind.go:33-85`. При `Open(port)` вызывается `DefaultDialer.ListenPacket(ctx, 0.0.0.0:port)`, но `common/dialer/default.go:302-312` полностью игнорирует `destination.Port` и открывает эфемерный порт (`d.udpAddr4 == ""`).
  2. **Отсутствие входящей маршрутизации в `sing-box` router:** методы `Endpoint.NewConnectionEx` и `Endpoint.NewPacketConnectionEx` объявлены в `protocol/awg/endpoint.go:217-259`, но **нигде не вызываются** (`awg.NewDevice` в `transport/awg/device.go:41` даже не принимает `Handler`). При `useIntegratedTun: false` (`transport/awg/tun_network.go:24`) создаётся клиентский `amneziawg-go/v3/tun/netstack.CreateNetTUN` без gVisor `NewTCPForwarder`/`NewUDPForwarder`. При `useIntegratedTun: true` (`transport/awg/tun_system.go:49`) пакеты уходят в kernel TUN, минуя роутер `sing-box`.
  3. **Ограничения схемы и клиента:** `useIntegratedTun` в camelCase без `omitempty` (`option/awg.go:10`), `preshared_key` (слитно), **отсутствует поле `reserved`** в `AwgPeerOptions`, жёстко задано `RemoteIsDomain: false` (`protocol/awg/endpoint.go:50`), не инициализируется `Endpoint.dnsRouter`.

#### Верификация `albrys-klanky/u-sing-box` (`feat/amneziawg-3.1`, коммит `c6a5c16`)
* **Все 4 дефекта `amnezia-box` полностью устранены:**
  1. **Точный `listen_port`:** `transport/awg/endpoint.go:468-496` использует `conn.NewStdNetBind(listenerControl)` (через `dialer.UDPListener`).
  2. **Полноценный inbound-роутинг:** `protocol/awg/endpoint.go:86` передаёт `Handler: ep`, а `transport/awg/device_stack.go:81-97` подключает gVisor `NewTCPForwarder`, `NewUDPForwarder` и `NewICMPForwarder`.
  3. **Чистая схема без костылей (`option/awg.go:17-68`):** `"type": "awg"` (`constant/proxy.go:20`), нет `useIntegratedTun` (стандартный `system: bool, omitempty`), `peers[].pre_shared_key`, `peers[].reserved: []uint8`, `peers[].persistent_keepalive_interval: *AWGUint16Range`, доменный резолвинг пиров (`RemoteIsDomain` + `ResolvePeer` в `protocol/awg/endpoint.go:67-70,116-118`).
  4. **Единый тип `"type": "awg"`:** чистый WireGuard полностью покрывается `"type": "awg"` с отключённой обфускацией (`"type": "wireguard"` в конфигах не используется и даже не требуется тег сборки `with_wireguard`).

---

### 2. Разделение веток за вторым хопом (`NL-VPS direct` vs `NL-VPS -> NL-WARP`)
**Статус: Подтверждено**

* В `u-sing-box` `protocol/awg/endpoint.go` прокидывает `metadata.Source` (туннельный IP пира) в `router`, где он матчится по `source_ip_cidr`.
* Два отдельных межсерверных линка (`link-nl-direct` -> `10.20.0.2/32`, `link-nl-warp` -> `10.20.0.3/32`), оба `"type": "awg"` без обфускации, приходят на `nl-awg-in` (`"type": "awg"` без обфускации) на `NL-VPS`, где `route.rules` делят их на `direct` и `nl-warp` (`"type": "awg"` без обфускации + `reserved`).
* В конец правил каждого inbound добавляется catch-all `{"inbound": ["..."], "action": "reject"}` для защиты от утечки немаршрутизированного трафика напрямую.

---

### 3. Вложенный трафик (`detour` AWG поверх AWG) и каскадный MTU
**Статус: Требует корректировки (подтверждено исправление в `u-sing-box`)**

* **В `amnezia-box v1.260910.0`:**
  * `awg -> detour -> wireguard`: **паника `SIGSEGV`** (`b.ctx == nil` в `transport/awg/bind.go:27-34`).
  * `awg -> detour -> awg`: **фатальная ошибка старта** (`connect udp [::]:0: no route to host`).
* **В `u-sing-box` (`feat/amneziawg-3.1`):**
  * `protocol/awg/endpoint.go:61-63` запрещает одновременное указание `detour` и `listen_port`.
  * `transport/awg/endpoint.go:497-503` + `transport/awg/client_bind.go` корректно открывают UDP-сокет поверх родительского `detour` (`c.dialer.ListenPacket(c.bindCtx, c.destination)`), а в `scripts/e2e-awg-netns.sh:555-660` есть собственный E2E-тест каскада `awg-inner -> detour -> awg-outer`.
  * **Живой тест на собранном `u-sing-box` (`with_gvisor,with_awg`):** `RU-VPS` с `link-nl-direct` (`type: "awg"`, `detour: "ru-warp"`) и `link-nl-warp` (`type: "awg"`, `detour: "ru-warp"`) поверх `ru-warp` (`type: "awg"`, `jc/jmin/jmax/i1` + `reserved`) прошёл `check` и стартовал за `0.01s` с логом `endpoint/awg[ru-warp]: outbound packet connection to 203.0.113.20:51820` для обоих линков.
* **Каскадный MTU:** `RU-WARP` `1280` -> `link-nl-*` поверх `RU-WARP` `1180` -> клиентский профиль `RU-WARP` `1220`, клиентские профили `NL-VPS` / `NL-WARP` `1140`.

---

### 4. Релизы движка и `BinaryProvider`
**Статус: Подтверждено**

* У `amnezia-vpn/amnezia-box` релизы `source-only` (`assets: []`).
* У `albrys-klanky/u-sing-box` пока `0` релизов: открыты PR #2 (`feat/amneziawg-3.1`), PR #3 (`chore/rename-u-sing-box`) и PR #12 (`ci/release-workflow` под теги `v*-u.*` с `SHA256SUMS` и SLSA).
* Живая сборка `u-sing-box` на `go1.26.12` с `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -tags "with_gvisor,with_awg"` проходит чисто и даёт статический бинарник без CGO.
* `BinaryProvider` реализует 3 стратегии: (а) локальная кросс-компиляция `u-sing-box` (пиннинг коммита, кэш + SHA-256) + загрузка по SFTP; (б) локальный `--binary`; (в) скачивание из GitHub Releases `u-sing-box` с проверкой `SHA256SUMS` после публикации релизов.

---

### 5. Специфика AmneziaWG 3.1 и режим чистого WireGuard поверх `"type": "awg"`
**Статус: Требует корректировки**

* **Подтверждено (`u-sing-box/transport/awg/endpoint.go:171-289` и `amneziawg-go/v3 v3.1.20260828`):**
  * `HeaderProtectionKey` (32 байта Base64, ненулевой) требует `S1..S4 >= 12` (`HeaderCipherNonceSize = 12`).
  * `H1..H4` — числа или диапазоны `"min-max"`, не содержат `0` и не пересекаются. При `HeaderProtectionKey + RandomTrailers: true` безопасный пресет — равные `S1 == S2 == S3 == S4 >= 12` и точечные `H1..H4 = "1".."4"` (исключает ложные срабатывания классификатора в `receive.go:618-655`).
  * При отключённой обфускации (`s1..s4`, `h1..h4`, `header_protection_key`, `random_trailers`, `disable_cookies`, `jc`/`jmin`/`jmax`/`i1..i5` опущены) `"type": "awg"` работает как чистый WireGuard.
* **Корректировки:**
  1. **Тег `<c>` НЕ поддерживается** ни в `amneziawg-go/v3 v3.1.20260828` (`device/obf.go:11-20`), ни в `u-sing-box` (`transport/awg/endpoint.go:422-442`). Валидатор `u-sing-box` разрешает **строго**: `<b 0x...>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` в `1..1000`).
  2. `ContentPaddingAddition` по `amneziawg-go/README.md` является **`client-side`** параметром (рекомендуется на обеих сторонах, но не обязателен на сервере).
  3. В клиентском `.conf` (`amneziawg-tools/src/config.c`, `parse_bool`) булевы `RandomTrailers` и `DisableCookies` записываются строго как **`on` / `off`**, а **не** `true`/`false`.

---

### 6. Нативная генерация Cloudflare WARP (без `wgcf`)
**Статус: Подтверждено (живой тест API + проверка `u-sing-box`)**

* `POST https://api.cloudflareclient.com/v0a2158/reg` (`User-Agent: okhttp/3.12.1`, `CF-Client-Version: a-6.10-2158`) -> `HTTP 200` (`warp_enabled: false`, `id`, `token`, `config.client_id`, `config.interface.addresses`, `config.peers[0]`).
* `PATCH https://api.cloudflareclient.com/v0a2158/reg/{id}` (`Authorization: Bearer {token}`, `{"warp_enabled": true}`) -> `HTTP 200`, `warp_enabled: true`.
* Base64-декодирование `config.client_id` даёт ровно 3 байта (`reserved`, в тесте `[225, 243, 217]`).
* **Критическое преимущество `u-sing-box`:** в `transport/awg/endpoint.go:113-115` `peers[].reserved` **разрешён одновременно с клиентской обфускацией (`jc`, `jmin`, `jmax`, `i1..i5`)** — запрещён только при wire-мутации (`s1..s4`, кастомные `h1..h4`, `header_protection_key`, `random_trailers`). Значит, `RU-WARP` получает **и** AWG-обфускацию для обхода DPI в РФ, **и** нативный 3-байтный `reserved` от WARP!

---

### 7. Безопасность, надёжность и защита от lockout
**Статус: Подтверждено**

* Строгий `HostKeyCallback` (`SHA256:...`), `0600` + атомарная запись `network.json` + `.bak`, запрет SSH-секретов в state, маскирование секретов в `diff`/логах, аккуратный `ufw` (только UDP-порты, без касания SSH) закреплены в `AGENTS.md`.
* `check` вызывает только `box.New(...)` без `box.Start()`, поэтому healthcheck (2–3 сек) и автоматический rollback после `systemctl restart` в `proxy sync` обязательны.

---

## Артефакты и файлы репозитория Фазы 0

* `docs/phase0-verification-report.md` — этот отчёт (сохранён в репозитории).
* `docs/amnezia-box-schema.md` — полная спецификация JSON-схемы `u-sing-box` (100% `"type": "awg"`, без `"wireguard"`), аудит дефектов `amnezia-box`, формат клиентского `.conf` и верифицированные `u-sing-box check`/`run` конфиги `RU-VPS` и `NL-VPS`.
* `AGENTS.md` — инженерные правила и жёсткие инварианты под `u-sing-box` и AWG-only.
* `docs/architecture.md` — схема `network.json`, CLI `awgmesh` и уточнённый план Фаз 1–6.

---

## Зафиксированные решения для Фазы 1

1. **Имя CLI-бинарника и Go-модуля:** бинарник `awgmesh`, Go-модуль `github.com/albrys-klanky/u-vpnet`.
2. **Размещение Go-проекта в репозитории:** плоская структура в корне репозитория (`go.mod`, `cmd/awgmesh`, `internal/...`) рядом с `docs/` и `AGENTS.md`.
