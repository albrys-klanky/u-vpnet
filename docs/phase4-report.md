# Phase 4 Report — `u-sing-box` Binary Resolver, Deploy, Drift Detection & Safe Sync

## 1. Implemented Components

### 1.1. `u-sing-box` Binary Resolver (`internal/binary`)
- `internal/binary/provider.go`: `Platform` (`LinuxAMD64`), `Artifact`, `ResolveOptions`, and `DefaultCacheDir` (`~/.cache/u-vpnet/bin`).
- `internal/binary/usingbox.go`: `USingBoxProvider` resolving Linux `amd64` binaries for `albrys-klanky/u-sing-box` in 3 modes:
  1. Explicit prebuilt local binary (`--binary`) with file validation and SHA-256 verification.
  2. GitHub Releases download (`albrys-klanky/u-sing-box`) with strict `SHA256SUMS` verification before extracting `.tar.gz` and caching under `~/.cache/u-vpnet/bin`.
  3. Local Go cross-compilation fallback (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -tags with_gvisor,with_awg`) pinned to commit `c6a5c16cf42b9d086c8e090331c082b4281ce626` and cached locally.
- `internal/binary/provider_test.go`: tests for local binary resolution, mock GitHub Release with valid `SHA256SUMS`, negative checksum tamper test (`SHA-256 mismatch`), and cache hit verification.

### 1.2. Deploy, Drift Detection & Safe Sync (`internal/ops/proxy.go`, `internal/ops/proxy_test.go`)
- `DeployProxy`:
  - Installs `u-sing-box` to `/usr/local/bin/u-sing-box` (`0755`), creates system user `u-sing-box`, and prepares `/etc/u-sing-box` (`0750`).
  - Installs a hardened systemd unit (`/etc/systemd/system/u-sing-box.service`: `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `LimitNOFILE=1048576`).
  - Optional `ufw`: adds **only** required inbound UDP ports when `ufw` is active and never modifies or deletes SSH rules.
  - Optional `sysctl`: `/etc/sysctl.d/99-u-vpnet-udp.conf` (16 MiB UDP socket buffers) + `sysctl --system`.
- `DiffProxy`: compares SHA-256 and unified diff of local vs. remote configuration with fail-closed secret redaction (`<redacted>`) by default (unmasked only with `--show-secrets`).
- `SyncProxy`: follows the strict pipeline `idempotent SHA-256 check` -> `upload tmp (0600)` -> `u-sing-box check -c <tmp>` -> `backup .bak (0600)` -> `atomic mv` -> `systemctl restart` -> `healthcheck` -> **automatic rollback** to `.bak` on any failure.
- `internal/ops/proxy_test.go`: integration tests against the mock SSH/SFTP server covering `check` abort behavior, default secret redaction in `diff`, and **automatic rollback** on healthcheck failure.

### 1.3. CLI Commands (`internal/cli/proxy.go`, `internal/cli/phase4_test.go`)
- `u-vpnet proxy deploy <server-id> [--binary <path>] [--release <tag>] [--skip-ufw] [--sysctl] [--allow-build]`
- `u-vpnet proxy diff [<server-id>|--all]`
- `u-vpnet proxy sync [<server-id>|--all] [--force]`

## 2. Quality Verification

- `go vet ./...` — 0 issues.
- `go test -race -count=1 ./...` — all packages PASS (`internal/binary`, `internal/ops`, `internal/cli`, etc.).
- `make build` — static `CGO_ENABLED=0` build succeeds.
