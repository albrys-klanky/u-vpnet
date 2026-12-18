package ops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

// ServerProbe describes OS and platform facts gathered from a target server.
type ServerProbe struct {
	OSID         string `json:"os_id"`
	OSVersion    string `json:"os_version"`
	OSPrettyName string `json:"os_pretty_name"`
	Arch         string `json:"arch"`
	Kernel       string `json:"kernel"`
	Hostname     string `json:"hostname"`
	IsUbuntuLTS  bool   `json:"is_ubuntu_lts"`
	IsAMD64      bool   `json:"is_amd64"`
}

// ServerStatus captures runtime health metrics for a server.
type ServerStatus struct {
	ServerID       string `json:"server_id"`
	Host           string `json:"host"`
	OSPrettyName   string `json:"os_pretty_name"`
	Kernel         string `json:"kernel"`
	Arch           string `json:"arch"`
	Uptime         string `json:"uptime"`
	LoadAvg        string `json:"load_avg"`
	MemorySummary  string `json:"memory_summary"`
	DiskRootUsage  string `json:"disk_root_usage"`
	ProxyService   string `json:"proxy_service"`
	RebootRequired bool   `json:"reboot_required"`
}

// UpdatesInfo summarizes available apt package updates on Ubuntu LTS.
type UpdatesInfo struct {
	ServerID        string   `json:"server_id"`
	UpgradableCount int      `json:"upgradable_count"`
	SecurityCount   int      `json:"security_count"`
	Packages        []string `json:"packages"`
	RebootRequired  bool     `json:"reboot_required"`
}

// UpdateApplyResult summarizes the result of applying non-interactive apt upgrades.
type UpdateApplyResult struct {
	ServerID       string `json:"server_id"`
	UpgradedOutput string `json:"upgraded_output"`
	RebootRequired bool   `json:"reboot_required"`
	Rebooted       bool   `json:"rebooted"`
}

// ProbeServer inspects OS release, kernel, and CPU architecture on the remote host.
func ProbeServer(ctx context.Context, r sshclient.Runner) (*ServerProbe, error) {
	script := `set -e
echo "ARCH=$(uname -m)"
echo "KERNEL=$(uname -r)"
echo "HOSTNAME=$(hostname)"
if [ -f /etc/os-release ]; then
  . /etc/os-release
  echo "OS_ID=${ID}"
  echo "OS_VERSION=${VERSION_ID}"
  echo "OS_PRETTY=${PRETTY_NAME}"
fi`
	res, err := r.Run(ctx, script)
	if err != nil {
		return nil, fmt.Errorf("probe server %s: %w", r.Host(), err)
	}
	kv := parseKeyValues(res.Stdout)
	p := &ServerProbe{
		OSID:         kv["OS_ID"],
		OSVersion:    kv["OS_VERSION"],
		OSPrettyName: kv["OS_PRETTY"],
		Arch:         kv["ARCH"],
		Kernel:       kv["KERNEL"],
		Hostname:     kv["HOSTNAME"],
	}
	p.IsAMD64 = p.Arch == "x86_64" || p.Arch == "amd64"
	p.IsUbuntuLTS = strings.EqualFold(p.OSID, "ubuntu") &&
		(strings.Contains(strings.ToUpper(p.OSPrettyName), "LTS") || isUbuntuLTSVersion(p.OSVersion))
	return p, nil
}

// BootstrapSSHKey validates an OpenSSH public key locally and installs it idempotently
// into the remote user's ~/.ssh/authorized_keys with strict 0700/0600 permissions.
// It never modifies /etc/ssh/sshd_config and creates no temporary files.
func BootstrapSSHKey(ctx context.Context, r sshclient.Runner, pubKeyRaw []byte) (string, error) {
	pubKey, comment, _, _, err := ssh.ParseAuthorizedKey(pubKeyRaw)
	if err != nil {
		return "", fmt.Errorf("invalid SSH public key: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey)))
	if comment != "" && !strings.ContainsAny(comment, "\r\n") {
		line = line + " " + strings.TrimSpace(comment)
	}
	fp := ssh.FingerprintSHA256(pubKey)

	script := fmt.Sprintf(`set -e
umask 077
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
touch "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
KEY=%s
if ! grep -qxF -- "$KEY" "$HOME/.ssh/authorized_keys"; then
  if [ -s "$HOME/.ssh/authorized_keys" ] && [ -n "$(tail -c1 "$HOME/.ssh/authorized_keys")" ]; then
    printf '\n' >> "$HOME/.ssh/authorized_keys"
  fi
  printf '%%s\n' "$KEY" >> "$HOME/.ssh/authorized_keys"
fi`, sshclient.ShellQuote(line))

	if _, err := r.Run(ctx, script); err != nil {
		return "", fmt.Errorf("install SSH public key on %s: %w", r.Host(), err)
	}
	return fp, nil
}

func isUbuntuLTSVersion(ver string) bool {
	parts := strings.Split(ver, ".")
	if len(parts) != 2 {
		return false
	}
	yr, err := strconv.Atoi(parts[0])
	return err == nil && yr%2 == 0 && parts[1] == "04"
}

// GetServerStatus collects OS, uptime, load, memory, root disk, proxy systemd state, and reboot flag.
func GetServerStatus(ctx context.Context, serverID string, r sshclient.Runner) (*ServerStatus, error) {
	script := `set -e
if [ -f /etc/os-release ]; then . /etc/os-release; echo "OS_PRETTY=${PRETTY_NAME}"; fi
echo "KERNEL=$(uname -r)"
echo "ARCH=$(uname -m)"
echo "UPTIME=$(uptime -p 2>/dev/null || uptime)"
echo "LOAD=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null || echo unknown)"
echo "MEM=$(free -h 2>/dev/null | awk '/^Mem:/ {print $3 "/" $2}' || echo unknown)"
echo "DISK=$(df -h / 2>/dev/null | awk 'NR==2 {print $3 "/" $2 " (" $5 ")"}' || echo unknown)"
SVC=$(systemctl is-active u-sing-box 2>/dev/null || echo not-installed)
echo "SERVICE=${SVC}"
if [ -f /var/run/reboot-required ]; then echo "REBOOT=yes"; else echo "REBOOT=no"; fi`
	res, err := r.Run(ctx, script)
	if err != nil {
		return nil, fmt.Errorf("status on %s: %w", serverID, err)
	}
	kv := parseKeyValues(res.Stdout)
	return &ServerStatus{
		ServerID:       serverID,
		Host:           r.Host(),
		OSPrettyName:   kv["OS_PRETTY"],
		Kernel:         kv["KERNEL"],
		Arch:           kv["ARCH"],
		Uptime:         kv["UPTIME"],
		LoadAvg:        kv["LOAD"],
		MemorySummary:  kv["MEM"],
		DiskRootUsage:  kv["DISK"],
		ProxyService:   kv["SERVICE"],
		RebootRequired: kv["REBOOT"] == "yes",
	}, nil
}

// CheckUpdates refreshes apt metadata and lists upgradable and security packages without modifying the system.
func CheckUpdates(ctx context.Context, serverID string, r sshclient.Runner) (*UpdatesInfo, error) {
	script := `set -e
DEBIAN_FRONTEND=noninteractive apt-get update -qq
echo "---UPGRADABLE---"
apt-get -s upgrade 2>/dev/null | awk '/^Inst / {print $0}'
echo "---REBOOT---"
if [ -f /var/run/reboot-required ]; then echo "yes"; else echo "no"; fi`
	res, err := r.RunSudo(ctx, script)
	if err != nil {
		return nil, fmt.Errorf("check updates on %s: %w", serverID, err)
	}
	return parseUpdatesOutput(serverID, res.Stdout), nil
}

func parseUpdatesOutput(serverID, out string) *UpdatesInfo {
	info := &UpdatesInfo{
		ServerID: serverID,
		Packages: []string{},
	}
	section := ""
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case "---UPGRADABLE---":
			section = "upgradable"
			continue
		case "---REBOOT---":
			section = "reboot"
			continue
		}
		if trimmed == "" {
			continue
		}
		switch section {
		case "upgradable":
			if strings.HasPrefix(trimmed, "Inst ") {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 {
					info.Packages = append(info.Packages, fields[1])
					info.UpgradableCount++
					if strings.Contains(strings.ToLower(trimmed), "security") {
						info.SecurityCount++
					}
				}
			}
		case "reboot":
			if trimmed == "yes" {
				info.RebootRequired = true
			}
		}
	}
	return info
}

// ApplyUpdatesOptions configures optional apt upgrade behavior.
type ApplyUpdatesOptions struct {
	Autoremove bool
}

// ApplyUpdates runs non-interactive Ubuntu apt upgrades keeping existing config files safely.
func ApplyUpdates(ctx context.Context, serverID string, r sshclient.Runner, opts ...ApplyUpdatesOptions) (*UpdateApplyResult, error) {
	var opt ApplyUpdatesOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	var sb strings.Builder
	sb.WriteString(`set -e
DEBIAN_FRONTEND=noninteractive apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get -y \
  -o Dpkg::Options::="--force-confdef" \
  -o Dpkg::Options::="--force-confold" \
  upgrade
`)
	if opt.Autoremove {
		sb.WriteString("DEBIAN_FRONTEND=noninteractive apt-get -y autoremove\n")
	}
	sb.WriteString(`echo "---REBOOT---"
if [ -f /var/run/reboot-required ]; then echo "yes"; else echo "no"; fi`)

	res, err := r.RunSudo(ctx, sb.String())
	if err != nil {
		return nil, fmt.Errorf("apply updates on %s: %w", serverID, err)
	}
	const marker = "---REBOOT---"
	rebootReq := false
	upgradedOut := strings.TrimSpace(res.Stdout)
	if idx := strings.LastIndex(res.Stdout, marker); idx >= 0 {
		upgradedOut = strings.TrimSpace(res.Stdout[:idx])
		tail := strings.TrimSpace(res.Stdout[idx+len(marker):])
		if tail == "yes" {
			rebootReq = true
		}
	}
	return &UpdateApplyResult{
		ServerID:       serverID,
		UpgradedOutput: upgradedOut,
		RebootRequired: rebootReq,
	}, nil
}

// RebootOptions configures server reboot waiting behavior.
type RebootOptions struct {
	WaitTimeout  time.Duration
	PollInterval time.Duration
	InitialDelay time.Duration
}

// RebootServer triggers a remote reboot via sudo and waits for SSH to return and answer a health check.
func RebootServer(ctx context.Context, serverID string, r sshclient.Runner, dialFn func(context.Context) (sshclient.Runner, error), opts RebootOptions) error {
	if opts.WaitTimeout <= 0 {
		opts.WaitTimeout = 5 * time.Minute
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 3 * time.Second
	}
	if opts.InitialDelay <= 0 {
		opts.InitialDelay = 2 * time.Second
	}

	// Capture boot_id prior to reboot if available so we know the host actually restarted.
	prevBootID := ""
	if bRes, err := r.Run(ctx, "cat /proc/sys/kernel/random/boot_id 2>/dev/null || true"); err == nil {
		prevBootID = strings.TrimSpace(bRes.Stdout)
	}

	// Trigger asynchronous reboot so the SSH command returns cleanly before teardown.
	// Tolerate immediate SSH disconnect/EOF caused by reboot teardown, but fail on real exit errors (e.g. sudo denied).
	trigRes, trigErr := r.RunSudo(ctx, "nohup sh -c 'sleep 1 && reboot' >/dev/null 2>&1 &")
	_ = r.Close()
	if trigErr != nil && !isExpectedRebootDisconnect(trigRes, trigErr) {
		return fmt.Errorf("trigger reboot on %s: %w", serverID, trigErr)
	}

	waitCtx, cancel := context.WithTimeout(ctx, opts.WaitTimeout)
	defer cancel()

	select {
	case <-waitCtx.Done():
		return fmt.Errorf("timeout waiting for %s to reboot: %w", serverID, waitCtx.Err())
	case <-time.After(opts.InitialDelay):
	}

	ticker := time.NewTicker(opts.PollInterval)
	defer ticker.Stop()

	sawDowntime := false
	for {
		reconn, err := dialFn(waitCtx)
		if err != nil {
			sawDowntime = true
		} else {
			checkRes, runErr := reconn.Run(waitCtx, "cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo ok")
			_ = reconn.Close()
			if runErr != nil {
				sawDowntime = true
			} else {
				newBootID := strings.TrimSpace(checkRes.Stdout)
				if prevBootID != "" {
					if newBootID != "" && newBootID != "ok" && newBootID != prevBootID {
						return nil
					}
					if (newBootID == "" || newBootID == "ok") && sawDowntime {
						return nil
					}
				} else if sawDowntime {
					return nil
				}
			}
		}

		select {
		case <-waitCtx.Done():
			return fmt.Errorf("server %s did not come back online after reboot within %s: %w", serverID, opts.WaitTimeout, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func isExpectedRebootDisconnect(res *sshclient.ExecResult, err error) bool {
	if err == nil {
		return true
	}
	if res != nil && res.ExitCode > 0 {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "eof") ||
		strings.Contains(msg, "closed") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "exited without exit status")
}

func parseKeyValues(out string) map[string]string {
	kv := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return kv
}
