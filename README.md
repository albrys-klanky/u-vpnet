# `u-vpnet`

Cross-platform Go CLI for declarative management of Ubuntu LTS (`x86-64`) VPN server networks over [`albrys-klanky/u-sing-box`](https://github.com/albrys-klanky/u-sing-box) (`feat/amneziawg-3.1`) backed by a single `network.json` state file.

## Key Features

- **Single Source of Truth (`network.json`)**: atomic persistence (`0600`, `tmp + fsync + .bak + rename`), mandatory invariant validation before every write, and optional encryption at rest (`Argon2id + AES-256-GCM` via `u-vpnet state encrypt/decrypt`).
- **Exclusively `"type": "awg"` on `u-sing-box`**: all compiled server configurations target `u-sing-box` using `"type": "awg"` across three modes (`awg31`, `client_only` for WARP/Proton obfuscation, and `plain` for standard WireGuard compatibility).
- **Pinned SSH/SFTP Operations**: strict `host_key_fingerprint` verification (`SHA256:...`), `ssh-agent`, `key_path`, password / PAM keyboard-interactive auth (`ssh.password` in `network.json`, `UVPNET_SSH_PASSWORD[_<SERVER_ID>]`, or `--ask-pass`), `server bootstrap-key`, `ProxyJump` (with host-key pinning on every hop), and `SOCKS5` support. Zero `InsecureIgnoreHostKey`.
- **Idempotent Deploy with Auto-Rollback**: `upload tmp (0600)` -> `u-sing-box check` -> `backup` -> `atomic mv` -> `systemctl restart` -> `healthcheck` -> automatic rollback on any failure.
- **Native Cloudflare WARP & Amnezia Premium Compatibility**: WARP registration (`POST/PATCH /v0a2158/reg`), `client_id -> reserved [3]uint8` decoding, `--obfuscate`, `--proxy`, `--via-server`, `--probe`, plus full AWG 3.1 `.conf` import (`S1..S3 > 1000`, `PersistentKeepalive = 25-35`).
- **Client Bundles & Optional Dual-Stack IPv6**: `client add-bundle` with automatic multi-hop AWG-aware cascade MTU calculation, optional `--subnet-v6` dual-stack IPv4+IPv6 IPAM/routing/export, and AmneziaWG 3.1 `.conf` export (`0600`).

---

## Building

Requires Go 1.27.5+:

```bash
make build       # build for current OS -> build/u-vpnet
make test        # go test -race -count=1 ./...
make build-all   # cross-compile for darwin/arm64, darwin/amd64, linux/amd64, linux/arm64, windows/amd64
```

---

## Walkthrough (Acceptance Case: `RU-VPS -> RU-WARP -> NL-VPS -> NL-WARP`)

### 1. Initialize State and Add Servers

Obtain the SHA-256 SSH host key fingerprint for each server (`ssh-keyscan -t ed25519 <ip> | ssh-keygen -lf -`):

```bash
u-vpnet init --name main-vpn

u-vpnet server add ru-vps \
  --host 198.51.100.10 --user ubuntu --key-path ~/.ssh/id_ed25519 \
  --fingerprint SHA256:<ru-vps-fingerprint> --role entry --probe

u-vpnet server add nl-vps \
  --host 203.0.113.20 --user ubuntu --key-path ~/.ssh/id_ed25519 \
  --fingerprint SHA256:<nl-vps-fingerprint> --role exit --probe

# For fresh VPS hosts with password-only SSH (host key fingerprint is still strictly verified):
# u-vpnet server add fresh-vps --host 198.51.100.30 --user root --fingerprint SHA256:... --save-password --probe
# u-vpnet server bootstrap-key fresh-vps --pub-key ~/.ssh/id_ed25519.pub --set-key-path ~/.ssh/id_ed25519 --clear-password
```

### 2. Configure Inbounds (AWG 3.1 on Entry, Plain AWG on Exit; Optional `--subnet-v6`)

```bash
u-vpnet inbound add ru-vps ru-awg-in \
  --port 51820 --subnet 10.10.0.0/24 --mode awg31 --preset rf-strict

u-vpnet inbound add nl-vps nl-awg-in \
  --port 51820 --subnet 10.20.0.0/24 --mode plain --mtu 1180
```

### 3. Register Independent WARP Accounts and Inter-Server Links

```bash
# RU-WARP with client-side obfuscation (Jc/Jmin/Jmax/I1 + reserved) and endpoint probing from RU-VPS
u-vpnet outbound generate-warp ru-vps ru-warp --obfuscate --via-server nl-vps --probe

# NL-WARP (independent account, plain mode with IPv6)
u-vpnet outbound generate-warp nl-vps nl-warp --ipv6

# Two RU -> NL server links routed over ru-warp (peers on NL-VPS are synchronized automatically)
u-vpnet outbound add-link ru-vps link-nl-direct \
  --to-server nl-vps --to-inbound nl-awg-in --detour ru-warp --mtu 1180

u-vpnet outbound add-link ru-vps link-nl-warp \
  --to-server nl-vps --to-inbound nl-awg-in --detour ru-warp --mtu 1180
```

> Instead of `generate-warp`, you can import an external `.conf` file (Cloudflare WARP / Proton VPN / Amnezia Premium):
> `u-vpnet outbound import ru-vps ru-proton --from proton.conf --kind proton --obfuscate`

### 4. Configure Profile Routing

```bash
u-vpnet route add ru-vps r-ru-warp   --inbound ru-awg-in --profile warp      --outbound ru-warp
u-vpnet route add ru-vps r-nl-direct --inbound ru-awg-in --profile nl-direct --outbound link-nl-direct
u-vpnet route add ru-vps r-nl-warp   --inbound ru-awg-in --profile nl-warp   --outbound link-nl-warp

u-vpnet route add nl-vps nl-r-direct --inbound nl-awg-in --source-cidr 10.20.0.2/32 --outbound direct
u-vpnet route add nl-vps nl-r-warp   --inbound nl-awg-in --source-cidr 10.20.0.3/32 --outbound nl-warp
```

### 5. Create a Client Bundle (`alice`) and Verify the Graph

```bash
u-vpnet client add-bundle alice \
  --server ru-vps --inbound ru-awg-in \
  --profiles warp,nl-direct,nl-warp \
  --export-dir ./out/alice

u-vpnet validate
u-vpnet graph
```

### 6. Deploy, Detect Drift, Sync, and Diagnose

```bash
u-vpnet proxy deploy ru-vps --sysctl
u-vpnet proxy deploy nl-vps --sysctl

u-vpnet proxy diff --all
u-vpnet proxy sync --all
u-vpnet doctor         # offline state & compiler check (zero network calls)
u-vpnet doctor --all   # explicit live SSH check across all servers
```

### 7. Encrypt `network.json` at Rest and Revoke a Client

```bash
# Encrypt network.json on disk (Argon2id + AES-256-GCM)
u-vpnet state encrypt

# Once encrypted, all commands prompt for the passphrase transparently (or read UVPNET_STATE_PASSPHRASE)
u-vpnet client revoke alice-warp
u-vpnet proxy sync ru-vps

# Decrypt back to plaintext JSON if needed
u-vpnet state decrypt
```

---

## Ubuntu LTS OS Management

```bash
u-vpnet server status --all
u-vpnet server updates check --all
u-vpnet server updates apply ru-vps --auto-reboot
u-vpnet server reboot nl-vps --wait-timeout 5m
u-vpnet server probe-mtu ru-vps --outbound link-nl-direct --apply   # optional DF-ping Path MTU discovery
```

---

## Project Documentation

- `AGENTS.md` — hard security and architecture invariants
- `docs/architecture.md` — `network.json` schema and implementation plan
- `docs/amnezia-box-schema.md` — verified `u-sing-box` AWG 3.1 schema
- `docs/phase0-verification-report.md` … `docs/phase6-report.md` — phase completion reports
