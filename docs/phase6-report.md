# Отчёт по Фазе 6 — Hardening, диагностика, E2E Acceptance Case и кроссплатформенная сборка

## 1. Выполненные компоненты

### 1.1. Опциональное шифрование `network.json` (`internal/state/crypto_envelope.go`, `internal/state/store.go`, `internal/cli/state_cmd.go`)
- Конверт шифрования `Argon2id` (`time=3`, `memory=64 MiB`, `threads=4`, `keyLen=32`) + `AES-256-GCM` с привязкой параметров конверта через AAD.
- Зануление производного ключа в памяти (`zeroBytes`), атомарная перезапись (`0600` + `.bak`), прозрачная расшифровка/повторное шифрование в `cli.App.loadState()` / `saveState()`.
- Ввод парольной фразы через интерактивный TTY (`golang.org/x/term.ReadPassword`) или переменную окружения `AWGMESH_STATE_PASSPHRASE` (парольная фраза никогда не передаётся флагом CLI).
- Команды `awgmesh state encrypt` и `awgmesh state decrypt` + unit-тесты на round-trip, неверный пароль и обнаружение подмены ciphertext (`crypto_envelope_test.go`).

### 1.2. Диагностика (`internal/ops/doctor.go`, `internal/ops/doctor_test.go`, `internal/cli/doctor.go`)
- Команда `awgmesh doctor [--server <id>] [--offline]` (алиас `diagnose`):
  - Проверка всех локальных инвариантов `network.json` и компиляции конфигов.
  - Живые проверки по pinned SSH: ОС/архитектура (Ubuntu LTS `x86_64`), бинарник `u-sing-box`, статус systemd-юнита, открытые UDP-порты inbound'ов (`ss -uln`), дрейф конфига (`DiffProxy`), доступность WARP-эндпоинтов и `/var/run/reboot-required`.

### 1.3. End-to-End Acceptance Case (`internal/cli/e2e_acceptance_test.go`)
- Полный сквозной тест сценария `RU-VPS (awg31 + client_only RU-WARP + 2 server_links) -> NL-VPS (plain + NL-WARP)` с двумя независимыми mock SSH/SFTP серверами и mock Cloudflare WARP API:
  - `init` -> `server add --probe` -> `inbound add` -> `outbound generate-warp` -> `outbound add-link` -> `route add` -> `client add-bundle alice --export-dir ... --qr` -> `validate` -> `graph` -> `proxy render` (проверка: только `"type": "awg"`, 0 `"type": "wireguard"`, маскирование `<redacted>`) -> `proxy deploy` + `proxy diff` -> `doctor` -> `state encrypt` -> `client revoke alice-warp` (прозрачно на зашифрованном файле!) -> `state decrypt` -> проверка удаления пира из рендера.

### 1.4. Документация и кроссплатформенная сборка
- Полный `/README.md` с пошаговой инструкцией Acceptance Case и гайдом по добавлению новых адаптеров (`EngineCompiler`, `BinaryProvider`).
- Проверена статическая кросс-сборка `make build-all` (`CGO_ENABLED=0`) под 5 платформ:
  - `darwin/arm64`
  - `darwin/amd64`
  - `linux/amd64`
  - `linux/arm64`
  - `windows/amd64`

## 2. Финальная проверка качества

- `go vet ./...` — 0 замечаний.
- `go test -race -count=1 ./...` — все пакеты PASS.
- `make build-all` — все 5 кроссплатформенных бинарников собраны успешно.
- Инварианты `AGENTS.md`: 0 использований `InsecureIgnoreHostKey`, исключительно `"type": "awg"`, валидация перед атомарной `0600`-записью, маскирование секретов по умолчанию, rollback-safe sync.
