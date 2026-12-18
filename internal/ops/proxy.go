package ops

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/binary"
	"github.com/albrys-klanky/u-vpnet/internal/compiler"
	"github.com/albrys-klanky/u-vpnet/internal/compiler/usingbox"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

const (
	DefaultRemoteBinaryPath  = "/usr/local/bin/u-sing-box"
	DefaultRemoteConfigDir   = "/etc/u-sing-box"
	DefaultRemoteConfigPath  = "/etc/u-sing-box/config.json"
	DefaultRemoteServiceName = "u-sing-box"
	DefaultSystemdUnitPath   = "/etc/systemd/system/u-sing-box.service"
	DefaultSysctlPath        = "/etc/sysctl.d/99-u-vpnet-udp.conf"
)

// ProxyPaths allows tests to relocate remote filesystem paths (defaults to production /usr/local/bin & /etc/u-sing-box).
type ProxyPaths struct {
	BinaryPath  string
	ConfigDir   string
	ConfigPath  string
	ServiceName string
	UnitPath    string
	SysctlPath  string
	StagingDir  string
}

func (p ProxyPaths) withDefaults() ProxyPaths {
	if p.BinaryPath == "" {
		p.BinaryPath = DefaultRemoteBinaryPath
	}
	if p.ConfigDir == "" {
		p.ConfigDir = DefaultRemoteConfigDir
	}
	if p.ConfigPath == "" {
		p.ConfigPath = DefaultRemoteConfigPath
	}
	if p.ServiceName == "" {
		p.ServiceName = DefaultRemoteServiceName
	}
	if p.UnitPath == "" {
		p.UnitPath = DefaultSystemdUnitPath
	}
	if p.SysctlPath == "" {
		p.SysctlPath = DefaultSysctlPath
	}
	if p.StagingDir == "" {
		p.StagingDir = "/tmp"
	}
	return p
}

// DeployOptions controls proxy deploy behavior.
type DeployOptions struct {
	Artifact        binary.Artifact
	SkipUFW         bool
	ApplySysctl     bool
	HealthcheckWait time.Duration
	Paths           ProxyPaths
}

// DeployResult summarizes a proxy deployment.
type DeployResult struct {
	ServerID      string      `json:"server_id"`
	BinarySHA256  string      `json:"binary_sha256"`
	BinarySource  string      `json:"binary_source"`
	UFWConfigured bool        `json:"ufw_configured"`
	UFWPortsAdded []int       `json:"ufw_ports_added,omitempty"`
	SysctlApplied bool        `json:"sysctl_applied"`
	SyncResult    *SyncResult `json:"sync_result"`
}

// DiffResult summarizes configuration drift between local network.json and remote server.
type DiffResult struct {
	ServerID     string `json:"server_id"`
	RemoteExists bool   `json:"remote_exists"`
	RemoteSHA256 string `json:"remote_sha256"`
	LocalSHA256  string `json:"local_sha256"`
	InSync       bool   `json:"in_sync"`
	UnifiedDiff  string `json:"unified_diff,omitempty"`
}

// SyncOptions controls config sync and rollback behavior.
type SyncOptions struct {
	Force           bool
	HealthcheckWait time.Duration
	Paths           ProxyPaths
}

// SyncResult summarizes an idempotent config sync run.
type SyncResult struct {
	ServerID     string `json:"server_id"`
	Changed      bool   `json:"changed"`
	LocalSHA256  string `json:"local_sha256"`
	RemoteSHA256 string `json:"remote_sha256"`
	RolledBack   bool   `json:"rolled_back"`
	ServiceState string `json:"service_state"`
}

// RenderSystemdUnit returns a hardened systemd unit file for u-sing-box.
func RenderSystemdUnit(paths ProxyPaths) string {
	paths = paths.withDefaults()
	return fmt.Sprintf(`[Unit]
Description=u-sing-box AmneziaWG 3.1 Proxy Service (managed by u-vpnet)
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=u-sing-box
Group=u-sing-box
ExecStart=%s run -c %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

# Systemd Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadOnlyPaths=%s
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`, paths.BinaryPath, paths.ConfigPath, paths.ConfigDir)
}

// RenderSysctlUDP returns UDP buffer tuning suitable for high-throughput AWG tunnels.
func RenderSysctlUDP() string {
	return `# Managed by u-vpnet — UDP socket buffer tuning for AmneziaWG 3.1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
`
}

// DeployProxy installs u-sing-box binary, hardened systemd unit, optional ufw UDP rules & sysctl,
// and executes a safe SyncProxy for the server's compiled configuration.
func DeployProxy(ctx context.Context, netState *state.Network, serverID string, comp *usingbox.Compiler, r sshclient.Runner, opts DeployOptions) (*DeployResult, error) {
	srv, _ := netState.FindServer(serverID)
	if srv == nil {
		return nil, fmt.Errorf("server %q not found", serverID)
	}
	if opts.Artifact.Path == "" {
		return nil, fmt.Errorf("binary artifact path is empty")
	}
	paths := opts.Paths.withDefaults()

	cleanupRemote := func(remotePath string) {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = r.RunSudo(cctx, "rm -f "+sshclient.ShellQuote(remotePath))
	}

	// 1. Upload u-sing-box binary to staging path and atomically install to /usr/local/bin/u-sing-box (0755).
	stagedBin := path.Join(paths.StagingDir, fmt.Sprintf("u-sing-box.bin.%d", time.Now().UnixNano()))
	if err := r.UploadFile(ctx, opts.Artifact.Path, stagedBin, 0o755); err != nil {
		cleanupRemote(stagedBin)
		return nil, fmt.Errorf("upload u-sing-box binary: %w", err)
	}

	installScript := fmt.Sprintf(`set -e
if ! id -u u-sing-box >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin u-sing-box
fi
mkdir -p %s
chown root:u-sing-box %s
chmod 0750 %s
install -m 0755 -o root -g root %s %s
rm -f %s`,
		sshclient.ShellQuote(paths.ConfigDir),
		sshclient.ShellQuote(paths.ConfigDir),
		sshclient.ShellQuote(paths.ConfigDir),
		sshclient.ShellQuote(stagedBin),
		sshclient.ShellQuote(paths.BinaryPath),
		sshclient.ShellQuote(stagedBin),
	)
	if _, err := r.RunSudo(ctx, installScript); err != nil {
		cleanupRemote(stagedBin)
		return nil, fmt.Errorf("install u-sing-box binary on %s: %w", serverID, err)
	}

	// 2. Upload & install hardened systemd unit.
	stagedUnit := path.Join(paths.StagingDir, fmt.Sprintf("u-sing-box.service.%d", time.Now().UnixNano()))
	if err := r.UploadBytes(ctx, stagedUnit, []byte(RenderSystemdUnit(paths)), 0o644); err != nil {
		cleanupRemote(stagedUnit)
		return nil, fmt.Errorf("upload systemd unit: %w", err)
	}
	unitScript := fmt.Sprintf(`set -e
install -m 0644 -o root -g root %s %s
rm -f %s
systemctl daemon-reload
systemctl enable %s`,
		sshclient.ShellQuote(stagedUnit),
		sshclient.ShellQuote(paths.UnitPath),
		sshclient.ShellQuote(stagedUnit),
		sshclient.ShellQuote(paths.ServiceName),
	)
	if _, err := r.RunSudo(ctx, unitScript); err != nil {
		cleanupRemote(stagedUnit)
		return nil, fmt.Errorf("install systemd unit on %s: %w", serverID, err)
	}

	res := &DeployResult{
		ServerID:     serverID,
		BinarySHA256: opts.Artifact.SHA256,
		BinarySource: opts.Artifact.Source,
	}

	// 3. Optional UFW: ONLY add required inbound UDP ports if UFW is active; NEVER touch SSH rules!
	if !opts.SkipUFW && len(srv.Inbounds) > 0 {
		ports := make([]int, 0, len(srv.Inbounds))
		for _, inb := range srv.Inbounds {
			if inb.ListenPort > 0 {
				ports = append(ports, inb.ListenPort)
			}
		}
		sort.Ints(ports)

		ufwCheck, err := r.RunSudo(ctx, "command -v ufw >/dev/null 2>&1 && ufw status | head -n1 || echo inactive")
		if err == nil && strings.Contains(strings.ToLower(ufwCheck.Stdout), "active") && !strings.Contains(strings.ToLower(ufwCheck.Stdout), "inactive") {
			for _, port := range ports {
				allowCmd := fmt.Sprintf("ufw allow %d/udp comment %s", port, sshclient.ShellQuote("u-vpnet"))
				if _, err := r.RunSudo(ctx, allowCmd); err != nil {
					return nil, fmt.Errorf("ufw allow %d/udp on %s: %w", port, serverID, err)
				}
				res.UFWPortsAdded = append(res.UFWPortsAdded, port)
			}
			res.UFWConfigured = true
		}
	}

	// 4. Optional sysctl UDP buffer tuning.
	if opts.ApplySysctl {
		stagedSysctl := path.Join(paths.StagingDir, fmt.Sprintf("u-vpnet-sysctl.%d", time.Now().UnixNano()))
		if err := r.UploadBytes(ctx, stagedSysctl, []byte(RenderSysctlUDP()), 0o644); err != nil {
			cleanupRemote(stagedSysctl)
			return nil, fmt.Errorf("upload sysctl config: %w", err)
		}
		sysctlCmd := fmt.Sprintf(`set -e
install -m 0644 -o root -g root %s %s
rm -f %s
sysctl --system >/dev/null`,
			sshclient.ShellQuote(stagedSysctl),
			sshclient.ShellQuote(paths.SysctlPath),
			sshclient.ShellQuote(stagedSysctl),
		)
		if _, err := r.RunSudo(ctx, sysctlCmd); err != nil {
			cleanupRemote(stagedSysctl)
			return nil, fmt.Errorf("apply sysctl on %s: %w", serverID, err)
		}
		res.SysctlApplied = true
	}

	// 5. Perform safe config sync with check + healthcheck + rollback.
	syncRes, err := SyncProxy(ctx, netState, serverID, comp, r, SyncOptions{
		Force:           true,
		HealthcheckWait: opts.HealthcheckWait,
		Paths:           paths,
	})
	if err != nil {
		return nil, err
	}
	res.SyncResult = syncRes
	return res, nil
}

// DiffProxy compares the deterministically compiled local server config against the remote server config,
// redacting secrets unless showSecrets is true.
func DiffProxy(ctx context.Context, netState *state.Network, serverID string, comp *usingbox.Compiler, r sshclient.Runner, showSecrets bool, paths ProxyPaths) (*DiffResult, error) {
	paths = paths.withDefaults()
	localRaw, err := comp.CompileServer(netState, serverID)
	if err != nil {
		return nil, fmt.Errorf("compile local config for %s: %w", serverID, err)
	}
	localSum := crypto.SHA256Hex(localRaw)

	remoteRaw, remoteExists, err := fetchRemoteConfig(ctx, r, paths.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("read remote config on %s: %w", serverID, err)
	}

	res := &DiffResult{
		ServerID:     serverID,
		RemoteExists: remoteExists,
		LocalSHA256:  localSum,
	}
	if remoteExists {
		res.RemoteSHA256 = crypto.SHA256Hex(remoteRaw)
		res.InSync = res.RemoteSHA256 == res.LocalSHA256
	}
	if res.InSync {
		return res, nil
	}

	localDisp := localRaw
	remoteDisp := remoteRaw
	if !showSecrets {
		m, err := compiler.RedactConfigJSON(localRaw)
		if err != nil {
			return nil, fmt.Errorf("redact local config for %s (refusing unredacted diff): %w", serverID, err)
		}
		localDisp = m
		if len(remoteRaw) > 0 {
			rm, err := compiler.RedactConfigJSON(remoteRaw)
			if err != nil {
				return nil, fmt.Errorf("redact remote config for %s (refusing unredacted diff; pass --show-secrets to inspect raw non-JSON config): %w", serverID, err)
			}
			remoteDisp = rm
		}
	}

	res.UnifiedDiff = simpleUnifiedDiff(
		fmt.Sprintf("remote:%s:%s", serverID, paths.ConfigPath),
		fmt.Sprintf("local:%s:compiled.json", serverID),
		string(remoteDisp),
		string(localDisp),
	)
	return res, nil
}

// SyncProxy performs idempotent, rollback-safe configuration deployment:
// upload tmp (0600) -> u-sing-box check -> backup -> atomic mv -> systemctl restart -> healthcheck -> auto-rollback on error.
func SyncProxy(ctx context.Context, netState *state.Network, serverID string, comp *usingbox.Compiler, r sshclient.Runner, opts SyncOptions) (*SyncResult, error) {
	paths := opts.Paths.withDefaults()
	if opts.HealthcheckWait <= 0 {
		opts.HealthcheckWait = 2 * time.Second
	}

	localRaw, err := comp.CompileServer(netState, serverID)
	if err != nil {
		return nil, fmt.Errorf("compile config for %s: %w", serverID, err)
	}
	localSum := crypto.SHA256Hex(localRaw)

	remoteRaw, remoteExists, err := fetchRemoteConfig(ctx, r, paths.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("inspect remote config on %s: %w", serverID, err)
	}
	remoteSum := ""
	if remoteExists {
		remoteSum = crypto.SHA256Hex(remoteRaw)
	}

	// Idempotent no-op if config hash matches and service is already active.
	if !opts.Force && remoteExists && remoteSum == localSum {
		if activeRes, err := r.RunSudo(ctx, fmt.Sprintf("systemctl is-active %s", sshclient.ShellQuote(paths.ServiceName))); err == nil && strings.TrimSpace(activeRes.Stdout) == "active" {
			return &SyncResult{
				ServerID:     serverID,
				Changed:      false,
				LocalSHA256:  localSum,
				RemoteSHA256: remoteSum,
				ServiceState: "active",
			}, nil
		}
	}

	// Step 1: Upload candidate config to temp file with 0600 permissions.
	ts := time.Now().UnixNano()
	tmpRemote := path.Join(paths.StagingDir, fmt.Sprintf("u-sing-box-config-%d.json", ts))
	if err := r.UploadBytes(ctx, tmpRemote, localRaw, 0o600); err != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = r.RunSudo(cctx, "rm -f "+sshclient.ShellQuote(tmpRemote))
		cancel()
		return nil, fmt.Errorf("upload candidate config to %s: %w", serverID, err)
	}

	// Step 2: Validate candidate config via `u-sing-box check -c <tmp>` BEFORE touching live config.
	checkCmd := fmt.Sprintf("%s check -c %s", sshclient.ShellQuote(paths.BinaryPath), sshclient.ShellQuote(tmpRemote))
	if chkRes, err := r.RunSudo(ctx, checkCmd); err != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = r.RunSudo(cctx, "rm -f "+sshclient.ShellQuote(tmpRemote))
		cancel()
		detail := ""
		if chkRes != nil {
			detail = strings.TrimSpace(chkRes.Stderr)
			if detail == "" {
				detail = strings.TrimSpace(chkRes.Stdout)
			}
		}
		return nil, fmt.Errorf("remote u-sing-box check failed on %s (live config untouched): %s (%w)", serverID, detail, err)
	}

	// Step 3 & 4: Ensure ConfigDir permissions before setting umask 077, stage candidate on same filesystem,
	// back up existing config directly as 0600 root:root (zero group-readable window), and atomically mv into place.
	bakPath := paths.ConfigPath + ".bak"
	stagedTarget := path.Join(paths.ConfigDir, fmt.Sprintf(".config.json.new.%d", ts))
	swapScript := fmt.Sprintf(`set -e
mkdir -p %s
if id -u u-sing-box >/dev/null 2>&1; then
  chown root:u-sing-box %s
  chmod 0750 %s
fi
umask 077
cp %s %s
chown root:u-sing-box %s 2>/dev/null || true
chmod 0640 %s 2>/dev/null || chmod 0600 %s
if [ -f %s ]; then
  install -m 0600 -o root -g root %s %s
fi
mv -f %s %s
rm -f %s`,
		sshclient.ShellQuote(paths.ConfigDir),
		sshclient.ShellQuote(paths.ConfigDir),
		sshclient.ShellQuote(paths.ConfigDir),
		sshclient.ShellQuote(tmpRemote), sshclient.ShellQuote(stagedTarget),
		sshclient.ShellQuote(stagedTarget),
		sshclient.ShellQuote(stagedTarget), sshclient.ShellQuote(stagedTarget),
		sshclient.ShellQuote(paths.ConfigPath),
		sshclient.ShellQuote(paths.ConfigPath), sshclient.ShellQuote(bakPath),
		sshclient.ShellQuote(stagedTarget), sshclient.ShellQuote(paths.ConfigPath),
		sshclient.ShellQuote(tmpRemote),
	)
	if _, err := r.RunSudo(ctx, swapScript); err != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cleanupCmd := fmt.Sprintf("rm -f %s %s; if [ -f %s ]; then rm -f %s; fi",
			sshclient.ShellQuote(tmpRemote),
			sshclient.ShellQuote(stagedTarget),
			sshclient.ShellQuote(paths.ConfigPath),
			sshclient.ShellQuote(bakPath),
		)
		_, _ = r.RunSudo(cctx, cleanupCmd)
		cancel()
		return nil, fmt.Errorf("install config on %s: %w", serverID, err)
	}

	// Step 5 & 6: Restart service and verify healthcheck; auto-rollback on ANY failure!
	rollback := func(cause error) (*SyncResult, error) {
		// Use a fresh bounded context so rollback still executes if parent ctx timed out or was canceled.
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rbCancel()

		if remoteExists {
			rbScript := fmt.Sprintf(`set -e
if [ -f %s ]; then
  mv -f %s %s
  chown root:u-sing-box %s 2>/dev/null || true
  chmod 0640 %s 2>/dev/null || chmod 0600 %s
  systemctl restart %s || true
fi`,
				sshclient.ShellQuote(bakPath),
				sshclient.ShellQuote(bakPath), sshclient.ShellQuote(paths.ConfigPath),
				sshclient.ShellQuote(paths.ConfigPath),
				sshclient.ShellQuote(paths.ConfigPath), sshclient.ShellQuote(paths.ConfigPath),
				sshclient.ShellQuote(paths.ServiceName),
			)
			_, rbErr := r.RunSudo(rbCtx, rbScript)
			res := &SyncResult{
				ServerID:     serverID,
				Changed:      false,
				LocalSHA256:  localSum,
				RemoteSHA256: remoteSum,
				RolledBack:   rbErr == nil,
				ServiceState: "rolled-back",
			}
			if rbErr != nil {
				return res, fmt.Errorf("sync failed on %s (%w) AND rollback failed (%v)", serverID, cause, rbErr)
			}
			return res, fmt.Errorf("sync failed on %s; automatically rolled back to previous config: %w", serverID, cause)
		}

		// Initial deploy with no previous config: remove broken config and report RolledBack=false.
		cleanScript := fmt.Sprintf("rm -f %s && systemctl stop %s || true",
			sshclient.ShellQuote(paths.ConfigPath),
			sshclient.ShellQuote(paths.ServiceName),
		)
		_, cleanErr := r.RunSudo(rbCtx, cleanScript)
		res := &SyncResult{
			ServerID:     serverID,
			Changed:      false,
			LocalSHA256:  localSum,
			RemoteSHA256: "",
			RolledBack:   false,
			ServiceState: "failed",
		}
		if cleanErr != nil {
			return res, fmt.Errorf("initial sync failed on %s (%w) AND cleanup failed (%v)", serverID, cause, cleanErr)
		}
		return res, fmt.Errorf("initial sync failed on %s (no previous config to roll back to; removed broken config): %w", serverID, cause)
	}

	if _, err := r.RunSudo(ctx, fmt.Sprintf("systemctl restart %s", sshclient.ShellQuote(paths.ServiceName))); err != nil {
		return rollback(fmt.Errorf("systemctl restart: %w", err))
	}

	select {
	case <-ctx.Done():
		return rollback(ctx.Err())
	case <-time.After(opts.HealthcheckWait):
	}

	hcRes, err := r.RunSudo(ctx, fmt.Sprintf("systemctl is-active %s", sshclient.ShellQuote(paths.ServiceName)))
	if err != nil || hcRes == nil || strings.TrimSpace(hcRes.Stdout) != "active" {
		stateStr := ""
		if hcRes != nil {
			stateStr = strings.TrimSpace(hcRes.Stdout)
		}
		return rollback(fmt.Errorf("healthcheck failed: service state=%q err=%v", stateStr, err))
	}

	// Healthcheck passed: unconditionally remove any rollback backup (including stale backups from interrupted runs)
	// so no extra copy of private keys remains on the server.
	cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, _ = r.RunSudo(cctx, "rm -f "+sshclient.ShellQuote(bakPath))
	cancel()

	return &SyncResult{
		ServerID:     serverID,
		Changed:      true,
		LocalSHA256:  localSum,
		RemoteSHA256: localSum,
		RolledBack:   false,
		ServiceState: "active",
	}, nil
}

func fetchRemoteConfig(ctx context.Context, r sshclient.Runner, remotePath string) ([]byte, bool, error) {
	// Prefer SFTP first, fall back to sudo cat (when config is 0640 root:u-sing-box).
	if raw, err := r.DownloadBytes(ctx, remotePath); err == nil {
		return raw, true, nil
	}
	checkCmd := fmt.Sprintf("if [ -f %s ]; then cat %s; else exit 44; fi",
		sshclient.ShellQuote(remotePath), sshclient.ShellQuote(remotePath))
	res, err := r.RunSudo(ctx, checkCmd)
	if err != nil {
		if res != nil && res.ExitCode == 44 {
			return nil, false, nil
		}
		return nil, false, err
	}
	return []byte(res.Stdout), true, nil
}

func simpleUnifiedDiff(fromName, toName, a, b string) string {
	aLines := strings.Split(strings.TrimRight(a, "\n"), "\n")
	bLines := strings.Split(strings.TrimRight(b, "\n"), "\n")
	if a == "" {
		aLines = nil
	}
	if b == "" {
		bLines = nil
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", fromName, toName)
	maxLen := len(aLines)
	if len(bLines) > maxLen {
		maxLen = len(bLines)
	}
	for i := 0; i < maxLen; i++ {
		var al, bl string
		hasA := i < len(aLines)
		hasB := i < len(bLines)
		if hasA {
			al = aLines[i]
		}
		if hasB {
			bl = bLines[i]
		}
		if hasA && hasB && al == bl {
			fmt.Fprintf(&out, " %s\n", al)
			continue
		}
		if hasA {
			fmt.Fprintf(&out, "-%s\n", al)
		}
		if hasB {
			fmt.Fprintf(&out, "+%s\n", bl)
		}
	}
	return out.String()
}
