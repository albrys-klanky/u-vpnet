# AGENTS.md — Инженерные правила и жёсткие инварианты проекта `awgmesh`

Этот документ фиксирует обязательные архитектурные границы, правила безопасности и технические инварианты. Любое изменение кода или документации обязано им соответствовать.

---

## 1. Жёсткие инварианты

1. **Никакого `ssh.InsecureIgnoreHostKey()`.**
   Запрещено использовать `ssh.InsecureIgnoreHostKey()` где бы то ни было — ни в продакшен-коде, ни в тестах подключения к реальным серверам. Любое SSH-подключение обязано проверять `SHA256:...` host key fingerprint из `network.json` через строгий `HostKeyCallback`.
2. **Валидация до записи состояния.**
   Любое изменение `network.json` обязано пройти `validator.Validate(state)` до атомарной записи на диск (`tmp` в той же директории -> `chmod 0600` -> `fsync` -> бэкап `.bak` -> `rename`). В `network.json` **запрещено** хранить SSH-пароли и приватные SSH-ключи (только `key_path` или `ssh-agent`).
3. **Строгая привязка к верифицированной схеме движка и детерминизм.**
   Компилятор (`internal/compiler/usingbox` — основной движок `u-sing-box`) генерирует JSON строго по `docs/amnezia-box-schema.md` (никаких полей «по памяти»):
   - во всех сгенерированных серверных конфигах используется **исключительно `"type": "awg"`** (`"type": "wireguard"` **не используется**; чистый WireGuard компилируется как `"type": "awg"` без параметров обфускации);
   - используется `pre_shared_key` (с подчёркиванием), `reserved: [3]uint8` (когда нет wire-мутации `s1..s4`/`h1..h4`/`header_protection_key`/`random_trailers`), `system` опускается (`false`, userspace gVisor stack);
   - порядок эндпоинтов (провайдеры `detour` строго раньше зависимых), пиров, правил маршрутизации и ключей детерминирован — один и тот же `network.json` обязан давать побайтово идентичный JSON и стабильный SHA-256 для drift detection.
4. **Маскирование секретов по умолчанию.**
   Приватные ключи (`private_key`), `header_protection_key`, `pre_shared_key`, WARP `token` и `account_id` никогда не печатаются в stdout, stderr, логах и `proxy diff` без явного флага `--show-secrets` (или явного экспорта клиентского конфига).
5. **Идемпотентный и безопасный деплой с откатом.**
   Любой `proxy sync` на сервере выполняется строго по цепочке:
   `upload tmp (0600)` -> `u-sing-box check -c <tmp>` -> `backup current` -> `atomic mv` -> `systemctl restart` -> `healthcheck (2-3s)` -> автоматический rollback на бэкап при любой ошибке.
   При работе с `ufw` разрешено только добавлять нужные UDP-порты (если `ufw` активен) и категорически запрещено изменять/удалять правила SSH.

---

## 2. Специфические технические инварианты AWG 3.1 и `u-sing-box` (из Фазы 0)

- **Только `"type": "awg"`:** никаких эндпоинтов `"type": "wireguard"`. Три режима `"type": "awg"`:
  1. полный AWG 3.1 (сервер + клиенты);
  2. клиентская обфускация поверх чистого WG (`jc`/`jmin`/`jmax`/`i1..i5` + опционально `reserved` для WARP, при `s1..s4 = 0`, без кастомных `h1..h4`, `header_protection_key`, `random_trailers`, `disable_cookies`);
  3. чистый WG (все поля обфускации опущены; опционально `reserved`).
- **CPS-сигнатуры (`I1`..`I5`):** валидатор `u-sing-box` (`transport/awg/endpoint.go:422-442`) и `amneziawg-go/v3` поддерживают **строго** `<b 0x...>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>` (`N` в `1..1000`). **Никогда не генерировать `<c>`, `<d>`, `<ds>`, `<dz>`** — `u-sing-box` отвергнет их с `unknown CPS tag`.
- **Правила `HeaderProtectionKey` и `S1–S4`:** при непустом `header_protection_key` все четыре `s1`, `s2`, `s3`, `s4` обязаны быть `>= 12`, а ключ не может быть нулевым. При `random_trailers == true` и `header_protection_key != ""` генератор выставляет `s1 == s2 == s3 == s4 >= 12` и точечные `h1="1"`, `h2="2"`, `h3="3"`, `h4="4"`.
- **Правило `reserved`:** `peers[].reserved` (`[3]uint8`) запрещён одновременно с `s1..s4 > 0`, кастомными `h1..h4`, `header_protection_key` или `random_trailers`, но **разрешён** в режиме чистого WG и с клиентской обфускацией (`jc`, `jmin`, `jmax`, `i1..i5`).
- **Запрет `detour` + `listen_port`:** эндпоинт с `detour` не может иметь `listen_port != 0`.
- **Клиентский `.conf`:** булевы поля `RandomTrailers` и `DisableCookies` сериализуются строго как `on` / `off` (по парсеру `amneziawg-tools/src/config.c`), а не `true`/`false`.
- **Каскадный MTU:** каждый вложенный хоп обязан иметь строго меньший MTU, чем родительский туннель (`WARP <= 1280`, внутренний линк поверх WARP `<= 1180`, клиентский конфиг за 2 хопами `<= 1140`).

---

## 3. Архитектурные границы слоёв

- **Чистое ядро (без сети, SSH, HTTP):**
  `internal/state`, `internal/validator`, `internal/crypto`, `internal/awg`, `internal/compiler/...`
  - Не импортируют `internal/sshclient`, `internal/warp`, `internal/ops`, `net/http` или `golang.org/x/crypto/ssh`.
  - Покрываются быстрыми детерминированными unit- и golden-тестами.
- **Слой эффектов и адаптеров:**
  `internal/binary`, `internal/warp`, `internal/sshclient`, `internal/ops`
  - Движок изолирован за `compiler.EngineCompiler` и `binary.BinaryProvider`.
  - Операции над серверами тестируются через локальный mock SSH/SFTP сервер (включая негативный тест на блокировку MitM при подмене host key).
- **Тонкий CLI-слой (`internal/cli`, `cmd/awgmesh`):**
  Только парсинг флагов Cobra, форматирование вывода и вызов сервисов ядра/ops.

---

## 4. Требования к тестированию и проверке

- Перед завершением каждой фазы прогонять `go test -race ./...` и `go vet ./...`.
- Все изменения компилятора обязаны иметь golden-тесты и проверяться через `u-sing-box check` (при наличии бинарника в окружении/кэше).
- Использовать кроссплатформенные конструкции (`filepath`, атомарный `os.Rename` в той же директории, `CGO_ENABLED=0` сборка под `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`).
