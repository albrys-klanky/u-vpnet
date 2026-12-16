# Отчёт по Фазе 4 — `BinaryProvider`, деплой, drift detection и безопасный sync

## 1. Выполненные компоненты

### 1.1. Адаптер получения бинарников (`internal/binary`)
- `internal/binary/provider.go`: интерфейс `BinaryProvider`, `Platform` (`LinuxAMD64`), `Artifact`, `ResolveOptions`.
- `internal/binary/usingbox.go`: реализация `USingBoxProvider` для `albrys-klanky/u-sing-box` в 3 режимах:
  1. Локальный предсобранный бинарник (`--binary`) с проверкой файла и SHA-256.
  2. Загрузка из GitHub Releases (`albrys-klanky/u-sing-box`) с обязательной сверкой `SHA256SUMS` до распаковки `.tar.gz` и кэшированием в `~/.cache/awgmesh/bin`.
  3. Локальная кросс-компиляция (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -tags with_gvisor,with_awg`) с пиннингом коммита (`c6a5c16cf42b9d086c8e090331c082b4281ce626`) и кэшированием.
- `internal/binary/provider_test.go`: тесты локального бинарника, mock GitHub Release с валидным `SHA256SUMS`, негативный тест на подмену контрольной суммы (`SHA-256 mismatch`) и тест попадания в кэш.

### 1.2. Деплой, дрейф и безопасный sync (`internal/ops/proxy.go`, `internal/ops/proxy_test.go`)
- `DeployProxy`:
  - Установка `u-sing-box` в `/usr/local/bin/u-sing-box` (`0755`), системного пользователя `u-sing-box`, каталога `/etc/u-sing-box` (`0750`).
  - Hardened systemd unit (`/etc/systemd/system/u-sing-box.service`: `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `LimitNOFILE=1048576`).
  - Опциональный `ufw`: добавляет **только** нужные UDP-порты inbound'ов при активном `ufw` и никогда не затрагивает правила SSH.
  - Опциональный `sysctl`: `/etc/sysctl.d/99-awgmesh-udp.conf` (UDP-буферы 16 МБ) + `sysctl --system`.
- `DiffProxy`: сравнение SHA-256 и unified diff локального и удалённого конфига с обязательным маскированием секретов (`<redacted>`) по умолчанию (раскрывается только при `--show-secrets`).
- `SyncProxy`: строго по цепочке `idempotent SHA-256 check` -> `upload tmp (0600)` -> `u-sing-box check -c <tmp>` -> `backup .bak (0600)` -> `atomic mv` -> `systemctl restart` -> `healthcheck` -> **автоматический rollback** на `.bak` при любом сбое.
- `internal/ops/proxy_test.go`: интеграционные тесты на mock SSH/SFTP сервере, включая проверку `check`-отмены, маскирования секретов в `diff` и **автоматического отката** при провале healthcheck.

### 1.3. CLI-команды (`internal/cli/proxy.go`, `internal/cli/phase4_test.go`)
- `awgmesh proxy deploy <server-id> [--binary <path>] [--release <tag>] [--skip-ufw] [--sysctl] [--allow-build]`
- `awgmesh proxy diff [<server-id>|--all]`
- `awgmesh proxy sync [<server-id>|--all] [--force]`

## 2. Проверка качества

- `go vet ./...` — 0 замечаний.
- `go test -race -count=1 ./...` — все пакеты PASS (`internal/binary`, `internal/ops`, `internal/cli` и др.).
- `make build` — успешная сборка `CGO_ENABLED=0`.
