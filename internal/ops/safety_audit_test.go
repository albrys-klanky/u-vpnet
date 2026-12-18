package ops

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/binary"
	"github.com/albrys-klanky/u-vpnet/internal/compiler/usingbox"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

// TestServerOpsMinimalFootprintZeroLeftoversAndNoDangerousCommands exercises the full server
// lifecycle and asserts:
//  1. Zero dangerous/destructive commands are ever issued (no SSH/sshd tampering, no rm -rf,
//     no ufw delete/disable/reset/enable, no apt-get install/dist-upgrade/autoremove by default,
//     no outbound curl/wget from servers).
//  2. Minimal server filesystem footprint with ZERO leftover staging/tmp/bak files after
//     DeployProxy, SyncProxy update, check failure, and rollback.
//  3. DiagnoseServer emits ZERO outbound ping probes unless CheckWARP is explicitly true.
func TestServerOpsMinimalFootprintZeroLeftoversAndNoDangerousCommands(t *testing.T) {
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

	var mu sync.Mutex
	serviceActive := false
	failCheck := false
	failHealth := false
	failSwap := false
	var pingCount int

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		mu.Lock()
		defer mu.Unlock()

		if strings.Contains(c, "ping ") {
			pingCount++
		}

		switch {
		case strings.Contains(c, "OS_ID="):
			return "ARCH=x86_64\nKERNEL=6.8.0-52-generic\nHOSTNAME=ru-vps\nOS_ID=ubuntu\nOS_VERSION=24.04\nOS_PRETTY=Ubuntu 24.04.2 LTS\n", "", 0
		case strings.Contains(c, "OS_PRETTY=") && strings.Contains(c, "SERVICE="):
			return "OS_PRETTY=Ubuntu 24.04.2 LTS\nKERNEL=6.8.0-52-generic\nARCH=x86_64\nUPTIME=up 1 day\nLOAD=0.01 0.01 0.01\nMEM=128Mi/1Gi\nDISK=2G/20G (10%)\nSERVICE=active\nREBOOT=no\n", "", 0
		case strings.Contains(c, "apt-get -s upgrade"):
			return "---UPGRADABLE---\n---REBOOT---\nno\n", "", 0
		case strings.Contains(c, "--force-confold"):
			return "0 upgraded, 0 newly installed, 0 to remove.\n---REBOOT---\nno\n", "", 0
		case strings.Contains(c, " version "):
			return "sing-box version 1.14.9-u.1\n", "", 0
		case strings.Contains(c, "ss -uln"):
			return "UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\nUNCONN 0 0 0.0.0.0:51821 0.0.0.0:*\n", "", 0
		case strings.Contains(c, "reboot-required"):
			return "no\n", "", 0
		case strings.Contains(c, "ufw status"):
			return "Status: active\n", "", 0
		case strings.HasPrefix(c, "ufw allow "):
			return "Rule added\n", "", 0
		case strings.Contains(c, " check -c "):
			if failCheck {
				return "", "simulated check fail\n", 1
			}
			return "", "", 0
		case strings.HasPrefix(c, "systemctl restart "):
			serviceActive = true
			return "", "", 0
		case strings.HasPrefix(c, "systemctl is-active "):
			if failHealth {
				return "failed\n", "", 3
			}
			if serviceActive {
				return "active\n", "", 0
			}
			return "inactive\n", "", 3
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
		case strings.Contains(c, "install -m 0600") && strings.Contains(c, paths.ConfigPath):
			if strings.Contains(c, "cp -p ") {
				t.Errorf("swapScript must not use cp -p (overrides umask 077): %s", c)
			}
			_ = os.MkdirAll(paths.ConfigDir, 0o700)
			if failSwap {
				// Simulate failure after creating .bak (e.g. disk full or mv error)
				if cur, err := os.ReadFile(paths.ConfigPath); err == nil {
					_ = os.WriteFile(paths.ConfigPath+".bak", cur, 0o600)
				}
				return "", "simulated swap failure\n", 1
			}
			if cur, err := os.ReadFile(paths.ConfigPath); err == nil {
				_ = os.WriteFile(paths.ConfigPath+".bak", cur, 0o600)
			}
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
			bak := paths.ConfigPath + ".bak"
			if b, err := os.ReadFile(bak); err == nil {
				_ = os.WriteFile(paths.ConfigPath, b, 0o600)
				_ = os.Remove(bak)
			}
			return "", "", 0
		case strings.HasPrefix(c, "rm -f "):
			// Actually remove the quoted target file(s) across compound cleanup commands so leftover assertions are genuine!
			for _, part := range strings.Split(c, ";") {
				part = strings.TrimSpace(part)
				if idx := strings.Index(part, "rm -f "); idx >= 0 {
					for _, tok := range strings.Fields(part[idx+len("rm -f "):]) {
						p := strings.Trim(tok, "';")
						if strings.HasPrefix(p, remoteRoot) {
							_ = os.Remove(p)
						}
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

	netState := buildPhase4TestNetwork(t, srv.Host, srv.Port, srv.ClientKey, srv.Fingerprint)
	// Add a WARP outbound on ru-vps so we can prove DiagnoseServer does NOT ping it by default!
	wPriv, wPub, _ := crypto.GenerateKeyPair()
	_, peerPub, _ := crypto.GenerateKeyPair()
	netState.Servers[0].Outbounds = append(netState.Servers[0].Outbounds, state.Outbound{
		ID:              "ru-warp",
		Kind:            state.OutboundKindWARP,
		ObfuscationMode: state.ObfuscationPlain,
		MTU:             1280,
		PrivateKey:      wPriv,
		PublicKey:       wPub,
		Address:         []string{"172.16.0.2/32"},
		Peer: &state.OutboundPeer{
			Address:    "162.159.192.5",
			Port:       2408,
			PublicKey:  peerPub,
			AllowedIPs: []string{"0.0.0.0/0", "::/0"},
			Reserved:   state.ReservedBytes{225, 243, 217},
		},
	})

	localBin := filepath.Join(tmp, "u-sing-box")
	if err := os.WriteFile(localBin, []byte("mock-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	art, err := binary.NewUSingBoxProvider().Resolve(context.Background(), binary.LinuxAMD64, binary.ResolveOptions{LocalBinary: localBin})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	runner, err := sshclient.Dial(ctx, srv.Host, netState.Servers[0].SSH, sshclient.DialOptions{})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer runner.Close()

	comp := usingbox.New()

	// Pre-plant a stale config.json.bak from a simulated prior interrupted run; initial DeployProxy must clean it up!
	_ = os.MkdirAll(paths.ConfigDir, 0o700)
	if err := os.WriteFile(paths.ConfigPath+".bak", []byte("stale-backup"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Minimal DeployProxy (default: no sysctl)
	if _, err := DeployProxy(ctx, netState, "ru-vps", comp, runner, DeployOptions{
		Artifact:        art,
		SkipUFW:         false,
		ApplySysctl:     false,
		HealthcheckWait: 10 * time.Millisecond,
		Paths:           paths,
	}); err != nil {
		t.Fatalf("DeployProxy: %v", err)
	}
	if _, statErr := os.Stat(paths.ConfigPath + ".bak"); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale config.json.bak to be unconditionally removed after initial DeployProxy")
	}

	// 2. Update config -> SyncProxy must delete config.json.bak after healthcheck passes!
	netState.Servers[0].Inbounds[0].ListenPort = 51821
	if _, err := SyncProxy(ctx, netState, "ru-vps", comp, runner, SyncOptions{
		HealthcheckWait: 10 * time.Millisecond,
		Paths:           paths,
	}); err != nil {
		t.Fatalf("SyncProxy update: %v", err)
	}

	// Verify exact minimal set of files on server (ZERO .bak, ZERO staging files, ZERO sysctl when not requested)!
	assertRemoteFilesExact := func(step string, wantFiles map[string]bool) {
		t.Helper()
		found := make(map[string]bool)
		err := filepath.WalkDir(remoteRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.IsDir() {
				rel, _ := filepath.Rel(remoteRoot, p)
				found[filepath.ToSlash(rel)] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: walk remoteRoot: %v", step, err)
		}
		for f := range found {
			if !wantFiles[f] {
				t.Fatalf("%s: UNEXPECTED LEFTOVER FILE ON SERVER: %s (all found: %v)", step, f, found)
			}
		}
		for f := range wantFiles {
			if !found[f] {
				t.Fatalf("%s: missing expected file on server: %s (all found: %v)", step, f, found)
			}
		}
	}

	expectedMinimal := map[string]bool{
		"usr/local/bin/u-sing-box":              true,
		"etc/systemd/system/u-sing-box.service": true,
		"etc/u-sing-box/config.json":            true,
	}
	assertRemoteFilesExact("after DeployProxy + SyncProxy update", expectedMinimal)

	// 3. Failed `u-sing-box check` must clean up staged temp file and leave live config untouched.
	liveBeforeFail, _ := os.ReadFile(paths.ConfigPath)
	netState.Servers[0].Inbounds[0].ListenPort = 51822
	mu.Lock()
	failCheck = true
	mu.Unlock()
	if _, err := SyncProxy(ctx, netState, "ru-vps", comp, runner, SyncOptions{
		HealthcheckWait: 10 * time.Millisecond,
		Paths:           paths,
	}); err == nil {
		t.Fatal("expected check failure")
	}
	assertRemoteFilesExact("after check failure", expectedMinimal)
	if got, _ := os.ReadFile(paths.ConfigPath); string(got) != string(liveBeforeFail) {
		t.Fatal("live config altered after check failure")
	}

	// 4. Failed healthcheck must roll back AND leave zero leftover .bak / .tmp files!
	mu.Lock()
	failCheck = false
	failHealth = true
	mu.Unlock()
	if res, err := SyncProxy(ctx, netState, "ru-vps", comp, runner, SyncOptions{
		HealthcheckWait: 10 * time.Millisecond,
		Paths:           paths,
	}); err == nil || res == nil || !res.RolledBack {
		t.Fatalf("expected automatic rollback, got res=%+v err=%v", res, err)
	}
	assertRemoteFilesExact("after rollback", expectedMinimal)
	if got, _ := os.ReadFile(paths.ConfigPath); string(got) != string(liveBeforeFail) {
		t.Fatal("rollback did not restore exact previous config")
	}

	// 4b. Failed swapScript after creating .bak must clean up tmpRemote, stagedTarget, AND bakPath!
	mu.Lock()
	failHealth = false
	failSwap = true
	mu.Unlock()
	if _, err := SyncProxy(ctx, netState, "ru-vps", comp, runner, SyncOptions{
		HealthcheckWait: 10 * time.Millisecond,
		Paths:           paths,
	}); err == nil {
		t.Fatal("expected swapScript failure")
	}
	assertRemoteFilesExact("after swapScript failure", expectedMinimal)
	if got, _ := os.ReadFile(paths.ConfigPath); string(got) != string(liveBeforeFail) {
		t.Fatal("live config altered after swapScript failure")
	}

	// Restore state to match live config on port 51821 and run OS ops + DiagnoseServer!
	netState.Servers[0].Inbounds[0].ListenPort = 51821
	mu.Lock()
	failSwap = false
	mu.Unlock()

	if _, err := ProbeServer(ctx, runner); err != nil {
		t.Fatalf("ProbeServer: %v", err)
	}
	if _, err := GetServerStatus(ctx, "ru-vps", runner); err != nil {
		t.Fatalf("GetServerStatus: %v", err)
	}
	if _, err := CheckUpdates(ctx, "ru-vps", runner); err != nil {
		t.Fatalf("CheckUpdates: %v", err)
	}
	if _, err := ApplyUpdates(ctx, "ru-vps", runner); err != nil {
		t.Fatalf("ApplyUpdates: %v", err)
	}

	// 5. DiagnoseServer default MUST emit ZERO outbound ping probes!
	rep := DiagnoseServer(ctx, netState, "ru-vps", comp, runner, DiagnoseOptions{Paths: paths})
	if !rep.OK {
		t.Fatalf("DiagnoseServer default failed: %+v", rep)
	}
	mu.Lock()
	defaultPings := pingCount
	mu.Unlock()
	if defaultPings != 0 {
		t.Fatalf("PRIVACY VIOLATION: default DiagnoseServer executed %d outbound ping command(s)", defaultPings)
	}

	// Explicitly opting into CheckWARP runs exactly 1 ping for ru-warp.
	repWARP := DiagnoseServer(ctx, netState, "ru-vps", comp, runner, DiagnoseOptions{Paths: paths, CheckWARP: true})
	if !repWARP.OK {
		t.Fatalf("DiagnoseServer CheckWARP failed: %+v", repWARP)
	}
	mu.Lock()
	optInPings := pingCount
	mu.Unlock()
	if optInPings != 1 {
		t.Fatalf("expected 1 ping with CheckWARP=true, got %d", optInPings)
	}

	// 6. Audit EVERY single remote command ever issued against strict safety invariants!
	forbiddenPatterns := []string{
		"rm -rf",
		"rm -r ",
		"/etc/ssh",
		"sshd",
		"ufw delete",
		"ufw disable",
		"ufw reset",
		"ufw enable",
		"ufw default",
		"ufw allow 22",
		"iptables",
		"nft ",
		"apt-get install",
		"apt install",
		"dist-upgrade",
		"full-upgrade",
		"autoremove",
		"chmod 777",
		"chmod 0777",
		"curl ",
		"wget ",
	}
	for _, rawCmd := range srv.Commands() {
		lower := strings.ToLower(sshclient.StripSudoWrapper(rawCmd))
		for _, bad := range forbiddenPatterns {
			if strings.Contains(lower, bad) {
				t.Fatalf("SAFETY VIOLATION: forbidden remote command pattern %q found in command:\n%s", bad, rawCmd)
			}
		}
	}
}
