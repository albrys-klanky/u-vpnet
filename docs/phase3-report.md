# Отчёт по Фазе 3 — Безопасный SSH/SFTP и управление ОС Ubuntu LTS

## 1. Выполненные компоненты

### 1.1. SSH/SFTP-клиент (`internal/sshclient`)
- `internal/sshclient/client.go`:
  - Интерфейс `Runner` (`Run`, `RunSudo`, `UploadBytes`, `UploadFile`, `DownloadBytes`, `DialContext`, `Close`).
  - Строгий `PinnedHostKeyCallback(expectedFingerprint)`: сверка `ssh.FingerprintSHA256(key)` с `host_key_fingerprint` из `network.json` через `subtle.ConstantTimeCompare`; любые подключения без валидного пина `SHA256:...` отклоняются до установки TCP-соединения.
  - Аутентификация через `SSH_AUTH_SOCK` (`ssh-agent`) и/или `ssh.key_path` (с поддержкой `~` и зашифрованных ключей через `AWGMESH_SSH_KEY_PASSPHRASE`; секреты и пароли никогда не хранятся в `network.json`).
  - Поддержка `ProxyJump` (через `JumpResolver` по серверу из `network.json` с обязательным host-key pinning и для bastion-хоста, глубина до 4 хопов) и `SOCKS5Proxy` (`socks5://` / `socks5h://`).
  - Аккуратный `RunSudo`: напрямую для `root`, иначе `sudo -n -- sh -c '<quoted>'` с безопасным POSIX-экранированием (`ShellQuote`), без зависания на вводе пароля.
  - SFTP-загрузка и скачивание (`github.com/pkg/sftp`) с принудительной установкой прав (`0600`).
- `internal/sshclient/mock.go` и `internal/sshclient/client_test.go`:
  - Локальный in-process SSH + SFTP + `direct-tcpip` сервер (`127.0.0.1:0`, эфемерные Ed25519 ключи).
  - Интеграционные тесты: `Run`, `RunSudo`, SFTP `0600` upload/download, `ProxyJump` с двойным pinning, отказ при пустом fingerprint и **негативный тест на блокировку MitM** (подмена host key -> `host key mismatch`, 0 выполненных команд).

### 1.2. Управление ОС Ubuntu LTS (`internal/ops/os.go`, `internal/ops/os_test.go`)
- `ProbeServer` — проверка OS release (`/etc/os-release`), Ubuntu LTS, ядра и `x86_64`.
- `GetServerStatus` — сбор ОС, ядра, uptime, loadavg, памяти, диска, статуса `systemctl is-active u-sing-box` и `/var/run/reboot-required`.
- `CheckUpdates` — `DEBIAN_FRONTEND=noninteractive apt-get update -qq` и разбор `apt-get -s upgrade` (общее число пакетов + security).
- `ApplyUpdates` — неинтерактивный `apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade` + `autoremove`.
- `RebootServer` — асинхронный `reboot` через `sudo` и ожидание смены `/proc/sys/kernel/random/boot_id` с переподключением по SSH в пределах `--wait-timeout`.

### 1.3. CLI-команды серверов (`internal/cli/server.go`, `internal/cli/root.go`, `internal/cli/phase3_test.go`)
- `awgmesh server add <id> --host ... --fingerprint SHA256:... [--port 22] [--user ubuntu] [--key-path ...] [--role ...] [--proxy-jump ...] [--socks5 ...] [--probe]`
- `awgmesh server list`
- `awgmesh server remove <id>`
- `awgmesh server status [<id>|--all]`
- `awgmesh server updates check [<id>|--all]`
- `awgmesh server updates apply <id> [--auto-reboot]`
- `awgmesh server reboot <id> [--wait-timeout 5m]`

## 2. Проверка качества

- `go vet ./...` — 0 замечаний.
- `go test -race -count=1 ./...` — все пакеты PASS (`internal/sshclient`, `internal/ops`, `internal/cli`, `internal/awg`, `internal/compiler/usingbox`, `internal/crypto`, `internal/state`, `internal/validator`).
- `make build` — успешная статическая сборка `CGO_ENABLED=0`.
- Инвариант безопасности: 0 использований `InsecureIgnoreHostKey` в кодовой базе; негативный MitM-тест подтвердил немедленный разрыв соединения при несовпадении `SHA256:...` fingerprint.
