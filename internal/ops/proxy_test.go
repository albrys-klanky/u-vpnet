package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/binary"
	"github.com/albrys-klanky/u-vpnet/internal/compiler/usingbox"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

func buildPhase4TestNetwork(t *testing.T, host string, port int, keyPath, fp string) *state.Network {
	t.Helper()
	netState := state.NewNetwork("p4-net", state.EngineTypeUSingBox)
	priv, pub, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	awgCfg, err := awg.GenerateServerPreset(awg.PresetRFStrict)
	if err != nil {
		t.Fatalf("preset: %v", err)
	}
	netState.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Role: "entry",
			Host: host,
			SSH: state.SSHConfig{
				Port:               port,
				User:               "ubuntu",
				KeyPath:            keyPath,
				HostKeyFingerprint: fp,
			},
			Inbounds: []state.Inbound{
				{
					ID:              "ru-awg-in",
					ObfuscationMode: state.ObfuscationAWG31,
					ListenPort:      51820,
					Subnet:          "10.10.0.0/24",
					Address:         "10.10.0.1/24",
					MTU:             1280,
					PrivateKey:      priv,
					PublicKey:       pub,
					AWG:             awgCfg,
				},
			},
		},
	}
	return netState
}

func TestDeployDiffSyncAndRollbackAgainstMockSSH(t *testing.T) {
	tmp := t.TempDir()
	remoteRoot := filepath.Join(tmp, "remote")
	paths := ProxyPaths{
		BinaryPath:  filepath.Join(remoteRoot, "usr/local/bin/u-sing-box"),
		ConfigDir:   filepath.Join(remoteRoot, "etc/u-sing-box"),
		ConfigPath:  filepath.Join(remoteRoot, "etc/u-sing-box/config.json"),
		ServiceName: "u-sing-box",
		UnitPath:    filepath.Join(remoteRoot, "etc/systemd/system/u-sing-box.service"),
		SysctlPath:  filepath.Join(remoteRoot, "etc/sysctl.d/99-u-vpnet-udp.conf"),
		StagingDir:  filepath.Join(remoteRoot, "tmp"),
	}
	_ = os.MkdirAll(paths.StagingDir, 0o700)
	_ = os.MkdirAll(filepath.Dir(paths.BinaryPath), 0o755)
	_ = os.MkdirAll(filepath.Dir(paths.UnitPath), 0o755)
	_ = os.MkdirAll(filepath.Dir(paths.SysctlPath), 0o755)

	var mu sync.Mutex
	failCheck := false
	failHealthcheck := false
	serviceActive := false
	var ufwCmds []string

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		mu.Lock()
		defer mu.Unlock()

		switch {
		case strings.Contains(c, "ufw status"):
			return "Status: active\n", "", 0
		case strings.HasPrefix(c, "ufw allow "):
			ufwCmds = append(ufwCmds, c)
			return "Rule added\n", "", 0
		case strings.Contains(c, " check -c "):
			if failCheck {
				return "", "invalid config: simulated check failure\n", 1
			}
			return "", "", 0
		case strings.HasPrefix(c, "systemctl restart "):
			serviceActive = true
			return "", "", 0
		case strings.HasPrefix(c, "systemctl is-active "):
			if failHealthcheck {
				return "failed\n", "", 3
			}
			if serviceActive {
				return "active\n", "", 0
			}
			return "inactive\n", "", 3
		case strings.Contains(c, "install -m 0600") && strings.Contains(c, paths.ConfigPath):
			// Simulate swapScript on real temp filesystem!
			_ = os.MkdirAll(paths.ConfigDir, 0o700)
			if cur, err := os.ReadFile(paths.ConfigPath); err == nil {
				_ = os.WriteFile(paths.ConfigPath+".bak", cur, 0o600)
			}
			// Find staged config file in StagingDir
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
		case strings.Contains(c, "mv -f ") && strings.Contains(c, ".bak"):
			// Execute rollback swap on real temp filesystem so we can assert file restoration!
			bak := paths.ConfigPath + ".bak"
			if b, err := os.ReadFile(bak); err == nil {
				_ = os.WriteFile(paths.ConfigPath, b, 0o600)
				_ = os.Remove(bak)
			}
			return "", "", 0
		case strings.Contains(c, "install -m 0755") && strings.Contains(c, paths.BinaryPath):
			entries, _ := os.ReadDir(paths.StagingDir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "u-sing-box.bin.") {
					src := filepath.Join(paths.StagingDir, e.Name())
					if data, err := os.ReadFile(src); err == nil {
						_ = os.WriteFile(paths.BinaryPath, data, 0o755)
						_ = os.Remove(src)
					}
				}
			}
			return "", "", 0
		case strings.Contains(c, "install -m 0644") && strings.Contains(c, paths.UnitPath):
			entries, _ := os.ReadDir(paths.StagingDir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "u-sing-box.service.") {
					src := filepath.Join(paths.StagingDir, e.Name())
					if data, err := os.ReadFile(src); err == nil {
						_ = os.WriteFile(paths.UnitPath, data, 0o644)
						_ = os.Remove(src)
					}
				}
			}
			return "", "", 0
		case strings.Contains(c, "install -m 0644") && strings.Contains(c, paths.SysctlPath):
			entries, _ := os.ReadDir(paths.StagingDir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "u-vpnet-sysctl.") {
					src := filepath.Join(paths.StagingDir, e.Name())
					if data, err := os.ReadFile(src); err == nil {
						_ = os.WriteFile(paths.SysctlPath, data, 0o644)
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

	localBin := filepath.Join(tmp, "u-sing-box")
	if err := os.WriteFile(localBin, []byte("mock-elf-binary"), 0o755); err != nil {
		t.Fatalf("write localBin: %v", err)
	}
	art, err := binary.NewUSingBoxProvider().Resolve(context.Background(), binary.LinuxAMD64, binary.ResolveOptions{LocalBinary: localBin})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	netState := buildPhase4TestNetwork(t, srv.Host, srv.Port, srv.ClientKey, srv.Fingerprint)
	comp := usingbox.New()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	runner, err := sshclient.Dial(ctx, srv.Host, netState.Servers[0].SSH, sshclient.DialOptions{})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer runner.Close()

	// 1. DeployProxy (with ufw + sysctl)
	dep, err := DeployProxy(ctx, netState, "ru-vps", comp, runner, DeployOptions{
		Artifact:        art,
		SkipUFW:         false,
		ApplySysctl:     true,
		HealthcheckWait: 50 * time.Millisecond,
		Paths:           paths,
	})
	if err != nil {
		t.Fatalf("DeployProxy: %v", err)
	}
	if !dep.UFWConfigured || len(dep.UFWPortsAdded) != 1 || dep.UFWPortsAdded[0] != 51820 || !dep.SysctlApplied {
		t.Fatalf("unexpected deploy result: %+v", dep)
	}
	// Ensure UFW NEVER touched SSH rules
	for _, ucmd := range ufwCmds {
		if strings.Contains(ucmd, "22") || strings.Contains(ucmd, "delete") || strings.Contains(ucmd, "reset") {
			t.Fatalf("SECURITY VIOLATION: ufw touched SSH or destructive command: %s", ucmd)
		}
	}
	unitBytes, err := os.ReadFile(paths.UnitPath)
	if err != nil || !strings.Contains(string(unitBytes), "NoNewPrivileges=true") || !strings.Contains(string(unitBytes), "ProtectSystem=strict") {
		t.Fatalf("systemd unit missing hardening: %v\n%s", err, string(unitBytes))
	}

	// 2. Idempotent SyncProxy (no-op when hash matches and active)
	syncNoop, err := SyncProxy(ctx, netState, "ru-vps", comp, runner, SyncOptions{
		HealthcheckWait: 50 * time.Millisecond,
		Paths:           paths,
	})
	if err != nil {
		t.Fatalf("SyncProxy noop: %v", err)
	}
	if syncNoop.Changed {
		t.Fatalf("expected idempotent no-op sync, got Changed=true")
	}

	// 3. DiffProxy after local change: secrets MUST be redacted by default!
	originalConfigBytes, _ := os.ReadFile(paths.ConfigPath)
	netState.Servers[0].Inbounds[0].ListenPort = 51821
	diffMasked, err := DiffProxy(ctx, netState, "ru-vps", comp, runner, false, paths)
	if err != nil {
		t.Fatalf("DiffProxy masked: %v", err)
	}
	if diffMasked.InSync {
		t.Fatal("expected drift after changing listen_port")
	}
	if strings.Contains(diffMasked.UnifiedDiff, netState.Servers[0].Inbounds[0].PrivateKey) {
		t.Fatal("SECURITY FAILURE: private_key leaked in default DiffProxy output!")
	}
	if !strings.Contains(diffMasked.UnifiedDiff, "<redacted>") {
		t.Fatalf("expected <redacted> marker in diff:\n%s", diffMasked.UnifiedDiff)
	}

	// 4. SyncProxy aborts cleanly on `u-sing-box check` failure without touching live config
	mu.Lock()
	failCheck = true
	mu.Unlock()
	if _, err := SyncProxy(ctx, netState, "ru-vps", comp, runner, SyncOptions{
		HealthcheckWait: 50 * time.Millisecond,
		Paths:           paths,
	}); err == nil || !strings.Contains(err.Error(), "check failed") {
		t.Fatalf("expected check failure error, got: %v", err)
	}
	afterCheckFail, _ := os.ReadFile(paths.ConfigPath)
	if string(afterCheckFail) != string(originalConfigBytes) {
		t.Fatal("live config was modified despite u-sing-box check failure!")
	}

	// 5. SyncProxy automatically rolls back when healthcheck fails after restart!
	mu.Lock()
	failCheck = false
	failHealthcheck = true
	mu.Unlock()
	rbRes, err := SyncProxy(ctx, netState, "ru-vps", comp, runner, SyncOptions{
		HealthcheckWait: 50 * time.Millisecond,
		Paths:           paths,
	})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error on healthcheck failure, got res=%+v err=%v", rbRes, err)
	}
	if rbRes == nil || !rbRes.RolledBack {
		t.Fatalf("expected RolledBack=true, got %+v", rbRes)
	}
	afterRollback, _ := os.ReadFile(paths.ConfigPath)
	if string(afterRollback) != string(originalConfigBytes) {
		t.Fatal("automatic rollback did not restore previous config.json!")
	}
}

func TestDiffProxyFailClosedOnInvalidRemoteJSON(t *testing.T) {
	tmp := t.TempDir()
	remoteRoot := filepath.Join(tmp, "remote")
	paths := ProxyPaths{
		BinaryPath:  filepath.Join(remoteRoot, "usr/local/bin/u-sing-box"),
		ConfigDir:   filepath.Join(remoteRoot, "etc/u-sing-box"),
		ConfigPath:  filepath.Join(remoteRoot, "etc/u-sing-box/config.json"),
		ServiceName: "u-sing-box",
		StagingDir:  filepath.Join(remoteRoot, "tmp"),
	}
	_ = os.MkdirAll(paths.ConfigDir, 0o700)
	// Write corrupt non-JSON containing a secret string on remote side.
	if err := os.WriteFile(paths.ConfigPath, []byte("not-json-with-secret-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		return "", "", 0
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	netState := buildPhase4TestNetwork(t, srv.Host, srv.Port, srv.ClientKey, srv.Fingerprint)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runner, err := sshclient.Dial(ctx, srv.Host, netState.Servers[0].SSH, sshclient.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	if _, err := DiffProxy(ctx, netState, "ru-vps", usingbox.New(), runner, false, paths); err == nil || !strings.Contains(err.Error(), "redact remote config") {
		t.Fatalf("expected fail-closed redaction error on non-JSON remote config, got: %v", err)
	}
}

func TestSyncProxyInitialDeployFailureNotMarkedRolledBack(t *testing.T) {
	tmp := t.TempDir()
	remoteRoot := filepath.Join(tmp, "remote")
	paths := ProxyPaths{
		BinaryPath:  filepath.Join(remoteRoot, "usr/local/bin/u-sing-box"),
		ConfigDir:   filepath.Join(remoteRoot, "etc/u-sing-box"),
		ConfigPath:  filepath.Join(remoteRoot, "etc/u-sing-box/config.json"),
		ServiceName: "u-sing-box",
		StagingDir:  filepath.Join(remoteRoot, "tmp"),
	}
	_ = os.MkdirAll(paths.StagingDir, 0o700)

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "exit 44"):
			if data, err := os.ReadFile(paths.ConfigPath); err == nil {
				return string(data), "", 0
			}
			return "", "", 44
		case strings.Contains(c, " check -c "):
			return "", "", 0
		case strings.HasPrefix(c, "systemctl is-active "):
			return "failed\n", "", 3
		case strings.Contains(c, "rm -f ") && strings.Contains(c, paths.ConfigPath):
			_ = os.Remove(paths.ConfigPath)
			return "", "", 0
		case strings.Contains(c, "install -m 0600") && strings.Contains(c, paths.ConfigPath):
			_ = os.MkdirAll(paths.ConfigDir, 0o700)
			_ = os.WriteFile(paths.ConfigPath, []byte(`{"broken":true}`), 0o600)
			return "", "", 0
		default:
			return "", "", 0
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	netState := buildPhase4TestNetwork(t, srv.Host, srv.Port, srv.ClientKey, srv.Fingerprint)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runner, err := sshclient.Dial(ctx, srv.Host, netState.Servers[0].SSH, sshclient.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	res, err := SyncProxy(ctx, netState, "ru-vps", usingbox.New(), runner, SyncOptions{
		HealthcheckWait: 20 * time.Millisecond,
		Paths:           paths,
	})
	if err == nil {
		t.Fatal("expected SyncProxy error on failed healthcheck")
	}
	if res == nil || res.RolledBack {
		t.Fatalf("expected RolledBack=false on initial deploy failure, got %+v", res)
	}
	if _, statErr := os.Stat(paths.ConfigPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected broken initial config to be removed, statErr=%v", statErr)
	}
}
