# Отчёт по Фазе 1 — Фундамент и чистое ядро состояния

**Статус:** готова к коммиту/пушу и верифицирована (`go vet ./...`, `go test -race -count=1 ./...`, `make build`).

---

## 1. Цель фазы

Инициализировать Go-модуль `awgmesh` с минимальными зависимостями, построить чистое ядро без сетевых/SSH-зависимостей (`internal/crypto`, `internal/state`, `internal/validator`, `internal/graph`) с атомарным хранением `network.json`, IPAM, строгим валидатором всех инвариантов графа и AWG 3.1, а также базовыми CLI-командами `init`, `validate`, `graph`.

---

## 2. Внесённые изменения (файлы Фазы 1)

| Файл | Действие | Назначение |
|---|---|---|
| `go.mod`, `go.sum` | созданы | Инициализирован Go-модуль `github.com/albrys-klanky/u-vpnet` с минимальными зависимостями Фазы 1 (`github.com/spf13/cobra`, `golang.org/x/crypto`). |
| `Makefile` | создан | Цели `build`, `test` (`-race`), `vet`, `fmt`, `build-all` (`CGO_ENABLED=0` под `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`), `clean`. |
| `.gitignore` | обновлён | Добавлены `network.json`, `network.json.bak`, `.awgmesh-cache/`, `out/` для исключения случайной утечки секретов в Git. |
| `cmd/awgmesh/main.go` | создан | Точка входа CLI-утилиты `awgmesh`. |
| `internal/crypto/crypto.go` | создан | Генерация и деривация X25519 ключей (clamping по RFC 7748), генерация 32-байтных ненулевых ключей (`PreSharedKey`, `HeaderProtectionKey`), `SHA256Hex`, валидация OpenSSH отпечатков `SHA256:<43-char-unpadded-b64>`, декодирование WARP `client_id -> [3]uint8`, `RedactSecret`. |
| `internal/crypto/crypto_test.go` | создан | Unit-тесты криптопримитивов, отбраковки нулевых/коротких ключей, проверки формата SSH-отпечатков и декодирования `client_id`. |
| `internal/state/types.go` | создан | Доменная модель `network.json` (`schema_version: 1`, `EngineConfig`, `DefaultsConfig`, `Server`, `SSHConfig`, `Inbound`, `AWGServerConfig`, `AWGClientDefaults`, `Outbound`, `OutboundPeer`, `ReservedBytes`, `WARPMeta`, `Route`, `Client`) и детерминированные хелперы поиска. |
| `internal/state/ipam.go` | создан | Детерминированный IPAM: `DefaultInboundAddress` (`10.10.0.0/24 -> 10.10.0.1/24`) и `AllocateInboundIP` (выделение следующего свободного `/32` с учётом интерфейса inbound, всех клиентов и входящих `server_link`, исключая network/broadcast адреса). |
| `internal/state/store.go` | создан | Атомарное чтение и запись `network.json`: обязательный вызов валидатора до записи, `SetEscapeHTML(false)` (CPS-теги `<b ...>` сохраняются без `\u003c`), временный файл в той же директории -> `chmod 0600` -> `fsync` -> бэкап `.bak` (`0600`) -> `os.Rename`. |
| `internal/state/store_test.go` | создан | Тесты отказа записи при ошибке валидации, прав `0600`, создания `.bak`, сохранности CPS-тегов и `reserved` при round-trip и IPAM-аллокации. |
| `internal/validator/cps.go` | создан | Строгий парсер CPS-сигнатур `I1..I5` по правилам `u-sing-box` (`transport/awg/endpoint.go:422-442`): допускаются только `<b>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` в `1..1000`); теги `<c>`, `<d>`, `<ds>`, `<dz>` жёстко отклоняются. Парсеры диапазонов `H1..H4` (uint32, без нуля) и таймингов (uint16 / `(off)`). |
| `internal/validator/validator.go` | создан | Полная валидация графа и инвариантов: уникальность ID/тегов/портов/IP/ключей, запрет inline SSH-ключей, проверка соответствия `private_key -> public_key`, правила AWG 3.1 (`S1..S4 >= 12` при `HeaderProtectionKey`, непересечение `H1..H4`), запрет `reserved` при wire-мутации, проверка циклов `detour` и глобальных циклов `server_link`, каскадный MTU по всей цепочке, уникальность WARP `account_id` на каждый VPS. |
| `internal/validator/validator_test.go` | создан | Тесты валидного Acceptance Case и негативные тесты: `<c>` CPS-тег, `S2 < 12` с HPK, пересечение `H1/H2`, дубль WARP-аккаунта, нарушение каскадного MTU, несовместимость `reserved` с wire-мутацией, цикл `detour`. |
| `internal/graph/graph.go` | создан | Рендеринг топологии сети в `ascii` и Graphviz `dot`. |
| `internal/cli/root.go` | создан | Каркас Cobra CLI, глобальные флаги `--state`, `--json`, `--show-secrets` и команды Фазы 1: `init`, `validate`, `graph`. |
| `internal/cli/root_test.go` | создан | Интеграционный тест команд `init`, `validate` и `graph --format ascii|dot`. |

---

## 3. Ключевые детали реализации

- **Сериализация `reserved`:** стандартный `encoding/json` кодирует Go `[]uint8` как Base64-строку; добавлен тип `state.ReservedBytes` с кастомным `MarshalJSON`/`UnmarshalJSON`, гарантирующий сериализацию в JSON-массив `[225, 243, 217]`.
- **Отключение HTML-экранирования JSON:** `json.Encoder.SetEscapeHTML(false)` в `state.Save` сохраняет CPS-теги `<b 0x...>` без искажения в `\u003c`.
- **Чистота границ слоёв:** пакеты `internal/crypto`, `internal/state`, `internal/validator`, `internal/graph` не имеют сетевых/HTTP/SSH зависимостей.

---

## 4. Результаты проверки

- `go vet ./...` — 0 ошибок.
- `go test -race -count=1 ./...` — `PASS` по всем пакетам (`internal/cli`, `internal/crypto`, `internal/state`, `internal/validator`).
- `make build` — бинарник `./cmd/awgmesh` собирается чисто (`CGO_ENABLED=0`).
