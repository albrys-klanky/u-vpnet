# Phase 3 Report — Secure SSH/SFTP & Ubuntu LTS OS Management

## 1. Implemented Components

### 1.1. SSH/SFTP Client (`internal/sshclient`)
- `internal/sshclient/client.go`:
  - `Runner` interface (`Run`, `RunSudo`, `UploadBytes`, `UploadFile`, `DownloadBytes`, `DialContext`, `Close`).
  - Strict `PinnedHostKeyCallback(expectedFingerprint)`: verifies `ssh.FingerprintSHA256(key)` against `host_key_fingerprint` from `network.json` using `subtle.ConstantTimeCompare`; connections without a valid `SHA256:...` pin are rejected before opening a TCP connection.
  - Authentication via `SSH_AUTH_SOCK` (`ssh-agent`) and/or `ssh.key_path` (supporting `~` expansion and encrypted keys via `UVPNET_SSH_KEY_PASSPHRASE`; passwords and private key contents are never stored in `network.json`).
  - Support for `ProxyJump` (via `JumpResolver` referencing servers in `network.json` with mandatory host-key pinning on bastion hops, up to 4 hops) and `SOCKS5Proxy` (`socks5://` / `socks5h://`).
  - Safe `RunSudo`: executes directly for `root`, otherwise uses `sudo -n -- sh -c '<quoted>'` with POSIX shell quoting (`ShellQuote`) so non-interactive commands never hang waiting for a password.
  - SFTP upload and download (`github.com/pkg/sftp`) with explicit file mode enforcement (`0600`).
- `internal/sshclient/mock.go` and `internal/sshclient/client_test.go`:
  - Local in-process SSH + SFTP + `direct-tcpip` test server (`127.0.0.1:0`, ephemeral Ed25519 keys).
  - Integration tests: `Run`, `RunSudo`, SFTP `0600` upload/download, `ProxyJump` with double pinning, rejection of empty fingerprints, and a **negative MitM test** (host key substitution -> `host key mismatch`, 0 commands executed).

### 1.2. Ubuntu LTS OS Management (`internal/ops/os.go`, `internal/ops/os_test.go`)
- `ProbeServer` — checks `/etc/os-release`, Ubuntu LTS version, kernel, and `x86_64` architecture.
- `GetServerStatus` — collects OS info, kernel, uptime, load average, memory, disk usage, `systemctl is-active u-sing-box`, and `/var/run/reboot-required`.
- `CheckUpdates` — runs `DEBIAN_FRONTEND=noninteractive apt-get update -qq` and parses `apt-get -s upgrade` (total and security packages).
- `ApplyUpdates` — non-interactive `apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade` + `autoremove`.
- `RebootServer` — triggers asynchronous `reboot` via `sudo` and waits for `/proc/sys/kernel/random/boot_id` to change across SSH reconnects within `--wait-timeout`.

### 1.3. Server CLI Commands (`internal/cli/server.go`, `internal/cli/root.go`, `internal/cli/phase3_test.go`)
- `u-vpnet server add <id> --host ... --fingerprint SHA256:... [--port 22] [--user ubuntu] [--key-path ...] [--role ...] [--proxy-jump ...] [--socks5 ...] [--probe]`
- `u-vpnet server list`
- `u-vpnet server remove <id>`
- `u-vpnet server status [<id>|--all]`
- `u-vpnet server updates check [<id>|--all]`
- `u-vpnet server updates apply <id> [--auto-reboot]`
- `u-vpnet server reboot <id> [--wait-timeout 5m]`

## 2. Quality Verification

- `go vet ./...` — 0 issues.
- `go test -race -count=1 ./...` — all packages PASS (`internal/sshclient`, `internal/ops`, `internal/cli`, `internal/awg`, `internal/compiler/usingbox`, `internal/crypto`, `internal/state`, `internal/validator`).
- `make build` — static `CGO_ENABLED=0` build succeeds.
- Security invariant: 0 occurrences of `InsecureIgnoreHostKey` across the codebase; the negative MitM test confirmed immediate connection termination on `SHA256:...` fingerprint mismatch.
