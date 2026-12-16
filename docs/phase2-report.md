# Отчёт по Фазе 2 — AWG 3.1, парсер провайдеров и компилятор `u-sing-box`

**Статус:** готова к коммиту/пушу и верифицирована (`go vet ./...`, `go test -race -count=1 ./...`, `make build`).

---

## 1. Цель фазы

Реализовать пресеты AWG 3.1 под DPI в РФ, парсер внешних WireGuard/AWG `.conf` (Cloudflare WARP, Proton VPN, Amnezia Premium), экспорт клиентских `.conf` и QR-кодов, а также детерминированный компилятор серверных конфигов за интерфейсом `EngineCompiler` с использованием **исключительно `"type": "awg"`** и соответствующие CLI-команды.

---

## 2. Внесённые изменения (файлы Фазы 2)

| Файл | Действие | Назначение |
|---|---|---|
| `go.mod`, `go.sum` | обновлены | Добавлена зависимость `github.com/skip2/go-qrcode` для генерации терминальных и PNG QR-кодов. |
| `internal/awg/presets.go` | создан | Генератор пресетов `rf-strict` и `rf-balanced` (случайные равные `S1==S2==S3==S4 >= 12`, точечные `H1..H4 = "1".."4"`, 32-байтный `HeaderProtectionKey`, `RandomTrailers: true`, `DisableCookies: true`, QUIC-подобный `I1` без тега `<c>`, рандомизированные тайминги) и `ClientOnlyObfuscationPreset` для WARP/Proton. |
| `internal/awg/conf_parser.go` | создан | Парсер `.conf` (INI) для WireGuard и AmneziaWG: поддержка комментариев, IPv4/IPv6, доменов, `Reserved`/`ClientID`, всех AWG-полей, автоматическая деривация `PublicKey` и опция `--obfuscate` (режим `client_only` без wire-мутаций). |
| `internal/awg/conf_export.go` | создан | Экспорт клиентских `.conf` в PascalCase по `amneziawg-tools/src/config.c` (`RandomTrailers = on/off`, `DisableCookies = on/off`), а также терминальный QR (`RenderQRTerminal`) и PNG QR (`WriteQRPNG` с правами `0600`). |
| `internal/awg/awg_test.go` | создан | Тесты пресетов, парсинга WARP `.conf` + `--obfuscate`, сериализации `on`/`off`, терминального и PNG (`0600`) QR-кода. |
| `internal/compiler/compiler.go` | создан | Интерфейс `EngineCompiler` (`Name`, `CompileServer`, `ValidateCapabilities`) и `RedactConfigJSON` (маскирует `private_key`, `header_protection_key`, `pre_shared_key`, `token`, `account_id` в `<redacted>` без HTML-экранирования). |
| `internal/compiler/registry.go` | создан | Реестр адаптеров `EngineCompiler` для подключения новых движков без изменения ядра. |
| `internal/compiler/usingbox/compiler.go` | создан | Детерминированный компилятор под `u-sing-box` (`sing-box 1.14.9`, `with_gvisor,with_awg`): строго `"type": "awg"` для всех inbound/outbound (никакого `"type": "wireguard"`), топологическая сортировка `detour`, автосинхронизация входящих `server_link` пиров на целевом сервере, пропуск правил для пустых профилей, обязательное catch-all `action: "reject"`, автоматический `domain_resolver: "dns-local"` для доменных пиров, сериализация `reserved` как `[225, 243, 217]`. |
| `internal/compiler/usingbox/compiler_test.go` | создан | Тесты побайтового детерминизма `RU-VPS` и `NL-VPS`, отсутствия `"wireguard"`, топологического порядка `ru-warp -> link-nl-*`, исключения отозванных клиентов, маскирования секретов и опционального запуска `u-sing-box check`. |
| `internal/cli/root.go` | обновлён | Подключён реестр `compiler.Registry` (`usingbox.New()`) и команды Фазы 2 (`inbound`, `outbound`, `route`, `client`, `proxy`). |
| `internal/cli/network.go` | создан | CLI-команды `inbound add/list/remove`, `outbound import/add-link/list/remove`, `route add/list/remove`. |
| `internal/cli/client.go` | создан | CLI-команды `client add/list/export/revoke` с автоподбором каскадного MTU (`1220` для single-hop, `1140` для multi-hop). |
| `internal/cli/proxy.go` | создан | CLI-команда `proxy render <server-id>` (маскирование секретов в stdout по умолчанию, запись `0600` при `--out`). |
| `internal/cli/phase2_test.go` | создан | Интеграционный тест всех CLI-команд Фазы 2 (`inbound`, `outbound import`/`add-link`, `route`, `client add`/`export --qr`/`revoke`, `proxy render`). |

---

## 3. Результаты проверки

- `go vet ./...` — 0 ошибок.
- `go test -race -count=1 ./...` — `PASS` по всем пакетам (`internal/awg`, `internal/cli`, `internal/compiler/usingbox`, `internal/crypto`, `internal/state`, `internal/validator`).
- `make build` — бинарник `./cmd/awgmesh` собирается чисто (`CGO_ENABLED=0`).
