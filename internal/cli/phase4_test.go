package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
)

func TestPhase4ProxyDeployDiffSyncCLI(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	remoteRoot := filepath.Join(tmp, "remote")
	paths := ops.ProxyPaths{
		BinaryPath:  filepath.Join(remoteRoot, "usr/local/bin/u-sing-box"),
		ConfigDir:   filepath.Join(remoteRoot, "etc/u-sing-box"),
		ConfigPath:  filepath.Join(remoteRoot, "etc/u-sing-box/config.json"),
		ServiceName: "u-sing-box",
		UnitPath:    filepath.Join(remoteRoot, "etc/systemd/system/u-sing-box.service"),
		SysctlPath:  filepath.Join(remoteRoot, "etc/sysctl.d/99-awgmesh-udp.conf"),
		StagingDir:  filepath.Join(remoteRoot, "tmp"),
	}
	_ = os.MkdirAll(paths.StagingDir, 0o700)
	_ = os.MkdirAll(filepath.Dir(paths.BinaryPath), 0o755)
	_ = os.MkdirAll(filepath.Dir(paths.UnitPath), 0o755)
	_ = os.MkdirAll(filepath.Dir(paths.SysctlPath), 0o755)

	localBin := filepath.Join(tmp, "u-sing-box-linux-amd64")
	if err := os.WriteFile(localBin, []byte("mock-binary"), 0o755); err != nil {
		t.Fatalf("write mock bin: %v", err)
	}

	serviceActive := false
	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "ufw status"):
			return "Status: active\n", "", 0
		case strings.HasPrefix(c, "ufw allow "):
			return "Rule added\n", "", 0
		case strings.Contains(c, " check -c "):
			return "", "", 0
		case strings.Contains(c, "systemctl restart "):
			serviceActive = true
			return "", "", 0
		case strings.Contains(c, "systemctl is-active "):
			if serviceActive {
				return "active\n", "", 0
			}
			return "inactive\n", "", 3
		case strings.Contains(c, "mv -f ") && strings.Contains(c, paths.ConfigPath):
			_ = os.MkdirAll(paths.ConfigDir, 0o700)
			entries, _ := os.ReadDir(paths.StagingDir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "u-sing-box-config-") {
					src := filepath.Join(paths.StagingDir, e.Name())
					if data, err := os.ReadFile(src); err == nil {
						_ = os.WriteFile(paths.ConfigPath, data, 0o600)
						_ = os.Remove(src)
					}
				}
			}
			return "", "", 0
		default:
			return "", "", 0
		}
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	runCLI := func(args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "phase4")
		app.Out = &out
		app.Err = &errBuf
		app.ProxyPathsOverride = &paths
		app.HealthcheckWaitOverride = 20 * time.Millisecond
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	if _, err := runCLI("init", "--name", "p4-cli"); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := runCLI("server", "add", "ru-vps",
		"--host", srv.Host,
		"--port", strconv.Itoa(srv.Port),
		"--user", "ubuntu",
		"--key-path", srv.ClientKey,
		"--fingerprint", srv.Fingerprint,
	); err != nil {
		t.Fatalf("server add: %v", err)
	}
	if _, err := runCLI("inbound", "add", "ru-vps", "ru-awg-in", "--port", "51820", "--subnet", "10.10.0.0/24"); err != nil {
		t.Fatalf("inbound add: %v", err)
	}

	// proxy deploy
	out, err := runCLI("proxy", "deploy", "ru-vps", "--binary", localBin, "--sysctl")
	if err != nil {
		t.Fatalf("proxy deploy: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Deployed u-sing-box to ru-vps") {
		t.Fatalf("unexpected deploy output:\n%s", out)
	}

	// proxy diff --all -> IN SYNC
	out, err = runCLI("proxy", "diff", "--all")
	if err != nil || !strings.Contains(out, "IN SYNC") {
		t.Fatalf("expected IN SYNC diff, err=%v out=%s", err, out)
	}

	// proxy sync --all -> unchanged
	out, err = runCLI("proxy", "sync", "--all")
	if err != nil || !strings.Contains(out, "unchanged") {
		t.Fatalf("expected unchanged sync, err=%v out=%s", err, out)
	}
}
