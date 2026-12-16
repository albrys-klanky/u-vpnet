# `awgmesh`

Кроссплатформенная CLI-утилита на Go для декларативного управления сетью VPN-серверов Ubuntu LTS (`x86-64`) с **AmneziaWG 3.1 (AWG 3.1)** поверх [`albrys-klanky/u-sing-box`](https://github.com/albrys-klanky/u-sing-box) (`feat/amneziawg-3.1`) вокруг единого файла состояния `network.json`.

## Ключевые особенности

- **Single Source of Truth (`network.json`)**: атомарная запись (`0600`, `tmp + fsync + .bak + rename`), обязательная валидация инвариантов до сохранения, опциональное шифрование at-rest (`Argon2id + AES-256-GCM` через `awgmesh state encrypt/decrypt`).
- **Только `"type": "awg"`**: все сгенерированные конфиги `u-sing-box` используют исключительно `"type": "awg"` в трёх режимах (`awg31`, `client_only` для WARP/Proton в РФ, `plain` для чистого WireGuard).
- **Безопасный SSH/SFTP**: жёсткая проверка `host_key_fingerprint` (`SHA256:...`), поддержка `ssh-agent`, `key_path`, `ProxyJump` (с двойным pinning) и `SOCKS5`. Никакого `InsecureIgnoreHostKey`.
- **Идемпотентный деплой с авто-откатом**: `upload tmp (0600)` -> `u-sing-box check` -> `backup` -> `atomic mv` -> `systemctl restart` -> `healthcheck` -> автоматический rollback при любом сбое.
- **Нативный Cloudflare WARP API**: регистрация аккаунтов (`POST/PATCH /v0a2158/reg`), декодирование `client_id -> reserved [3]uint8`, `--obfuscate`, `--proxy`, `--via-server` и `--probe`.
- **Клиентские пакеты и QR-коды**: `client add-bundle` с автоподбором каскадного MTU (`1220` / `1140`), экспорт AWG 3.1 `.conf` (`0600`) и терминальных/PNG QR-кодов.
- **Изоляция движка**: компиляция и получение бинарников изолированы за интерфейсами `compiler.EngineCompiler` и `binary.BinaryProvider`.

---

## Сборка

Требуется Go 1.25+ (проверено на Go 1.26.0):

```bash
make build       # сборка для текущей ОС -> build/awgmesh
make test        # go test -race -count=1 ./...
make build-all   # кросс-сборка под darwin/arm64, darwin/amd64, linux/amd64, linux/arm64, windows/amd64
```

---

## Пошаговый пример (Acceptance Case: `RU-VPS -> RU-WARP -> NL-VPS -> NL-WARP`)

### 1. Инициализация и добавление серверов

Получите SHA-256 фингерпринт каждого сервера (`ssh-keyscan -t ed25519 <ip> | ssh-keygen -lf -`):

```bash
awgmesh init --name main-vpn

awgmesh server add ru-vps \
  --host 198.51.100.10 --user ubuntu --key-path ~/.ssh/id_ed25519 \
  --fingerprint SHA256:<ru-vps-fingerprint> --role entry --probe

awgmesh server add nl-vps \
  --host 203.0.113.20 --user ubuntu --key-path ~/.ssh/id_ed25519 \
  --fingerprint SHA256:<nl-vps-fingerprint> --role exit --probe
```

### 2. Настройка inbound'ов (AWG 3.1 на RU, plain AWG на NL)

```bash
awgmesh inbound add ru-vps ru-awg-in \
  --port 51820 --subnet 10.10.0.0/24 --mode awg31 --preset rf-strict

awgmesh inbound add nl-vps nl-awg-in \
  --port 51820 --subnet 10.20.0.0/24 --mode plain --mtu 1180
```

### 3. Регистрация независимых WARP-аккаунтов и межузловых линков

```bash
# RU-WARP с клиентской обфускацией (Jc/Jmin/Jmax/I1 + reserved) и автоподбором endpoint с RU-VPS
awgmesh outbound generate-warp ru-vps ru-warp --obfuscate --via-server nl-vps --probe

# NL-WARP (отдельный аккаунт, без обфускации, с IPv6)
awgmesh outbound generate-warp nl-vps nl-warp --ipv6

# Два серверных линка RU -> NL поверх ru-warp (пиры на NL-VPS синхронизируются автоматически!)
awgmesh outbound add-link ru-vps link-nl-direct \
  --to-server nl-vps --to-inbound nl-awg-in --detour ru-warp --mtu 1180

awgmesh outbound add-link ru-vps link-nl-warp \
  --to-server nl-vps --to-inbound nl-awg-in --detour ru-warp --mtu 1180
```

> Вместо `generate-warp` можно импортировать внешний `.conf` (Cloudflare WARP / Proton VPN / Amnezia Premium):
> `awgmesh outbound import ru-vps ru-proton --from proton.conf --kind proton --obfuscate`

### 4. Маршрутизация профилей

```bash
awgmesh route add ru-vps r-ru-warp   --inbound ru-awg-in --profile warp      --outbound ru-warp
awgmesh route add ru-vps r-nl-direct --inbound ru-awg-in --profile nl-direct --outbound link-nl-direct
awgmesh route add ru-vps r-nl-warp   --inbound ru-awg-in --profile nl-warp   --outbound link-nl-warp

awgmesh route add nl-vps nl-r-direct --inbound nl-awg-in --source-cidr 10.20.0.2/32 --outbound direct
awgmesh route add nl-vps nl-r-warp   --inbound nl-awg-in --source-cidr 10.20.0.3/32 --outbound nl-warp
```

### 5. Создание клиентского пакета (`alice`) и проверка графа

```bash
awgmesh client add-bundle alice \
  --server ru-vps --inbound ru-awg-in \
  --profiles warp,nl-direct,nl-warp \
  --export-dir ./out/alice --qr

awgmesh validate
awgmesh graph
```

### 6. Деплой, drift detection, sync и диагностика

```bash
awgmesh proxy deploy ru-vps --sysctl
awgmesh proxy deploy nl-vps --sysctl

awgmesh proxy diff --all
awgmesh proxy sync --all
awgmesh doctor
```

### 7. Шифрование `network.json` и отзыв клиента

```bash
# Шифрование network.json на диске (Argon2id + AES-256-GCM)
awgmesh state encrypt

# После шифрования все команды прозрачно запрашивают парольную фразу (или читают AWGMESH_STATE_PASSPHRASE)
awgmesh client revoke alice-warp
awgmesh proxy sync ru-vps

# Расшифровка обратно в открытый JSON при необходимости
awgmesh state decrypt
```

---

## Управление ОС Ubuntu LTS

```bash
awgmesh server status --all
awgmesh server updates check --all
awgmesh server updates apply ru-vps --auto-reboot
awgmesh server reboot nl-vps --wait-timeout 5m
```

---

## Добавление нового адаптера прокси-движка

Движок изолирован за двумя интерфейсами:

1. **`compiler.EngineCompiler`** (`internal/compiler/compiler.go`):
   - Реализуйте новый пакет `internal/compiler/<engine>/` с методами `Name()`, `CompileServer(net, serverID)` и `ValidateCapabilities(net, serverID)`.
   - Зарегистрируйте адаптер в `compiler.NewRegistry(...)` в `internal/cli/root.go`.
2. **`binary.BinaryProvider`** (`internal/binary/provider.go`):
   - Реализуйте `Name()` и `Resolve(ctx, target, opts)` с проверкой SHA-256 артефакта.

Ядро (`internal/state`, `internal/validator`, `internal/crypto`, `internal/awg`) и операции (`internal/ops`, `internal/cli`) при этом не меняются.

---

## Документация проекта

- `AGENTS.md` — жёсткие инварианты безопасности и архитектуры
- `docs/architecture.md` — схема `network.json` и план реализации
- `docs/amnezia-box-schema.md` — верифицированная схема `u-sing-box` AWG 3.1
- `docs/phase0-verification-report.md` … `docs/phase6-report.md` — отчёты по всем фазам
