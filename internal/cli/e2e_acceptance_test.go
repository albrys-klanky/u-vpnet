package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

// TestE2EAcceptanceCase exercises the complete end-to-end Acceptance Case:
// RU-VPS (awg31 + client_only RU-WARP + 2 server_links) -> NL-VPS (plain + NL-WARP)
// + alice 3-profile bundle + render/deploy/diff/sync + doctor + state encrypt/decrypt + revoke.
func TestE2EAcceptanceCase(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	var seq atomic.Int32

	warpAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0a2158/reg":
			n := seq.Add(1)
			id := fmt.Sprintf("acc-0000-0000-0000-00000000000%d", n)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    id,
				"token": "tok-" + id,
				"config": map[string]any{
					"client_id": "4fPZ",
					"interface": map[string]any{
						"addresses": map[string]any{
							"v4": "172.16.0.2",
							"v6": "2606:4700:110:8f03::2",
						},
					},
					"peers": []map[string]any{
						{
							"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							"endpoint":   map[string]any{"v4": "162.159.192.5:2408"},
						},
					},
				},
			})
		case r.Method == http.MethodPatch:
			_, _ = w.Write([]byte(`{"warp_enabled":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer warpAPI.Close()

	// Create two independent mock Ubuntu LTS servers (RU-VPS and NL-VPS) sharing a single test ProxyPaths layout.
	makeMockVPS := func(name string) (*sshclient.MockServer, ops.ProxyPaths) {
		root := filepath.Join(tmp, "vps-"+name)
		p := ops.ProxyPaths{
			BinaryPath:  filepath.Join(root, "usr/local/bin/u-sing-box"),
			ConfigDir:   filepath.Join(root, "etc/u-sing-box"),
			ConfigPath:  filepath.Join(root, "etc/u-sing-box/config.json"),
			ServiceName: "u-sing-box",
			UnitPath:    filepath.Join(root, "etc/systemd/system/u-sing-box.service"),
			SysctlPath:  filepath.Join(root, "etc/sysctl.d/99-awgmesh-udp.conf"),
			StagingDir:  filepath.Join(root, "tmp"),
		}
		_ = os.MkdirAll(p.StagingDir, 0o700)
		_ = os.MkdirAll(filepath.Dir(p.BinaryPath), 0o755)
		_ = os.MkdirAll(filepath.Dir(p.UnitPath), 0o755)
		_ = os.MkdirAll(filepath.Dir(p.SysctlPath), 0o755)

		active := false
		srv, err := sshclient.NewMockServer(filepath.Join(tmp, "ssh-"+name), func(cmd string) (string, string, int) {
			c := sshclient.StripSudoWrapper(cmd)
			switch {
			case strings.Contains(c, "OS_ID="):
				return "ARCH=x86_64\nKERNEL=6.8.0-52-generic\nHOSTNAME=" + name + "\nOS_ID=ubuntu\nOS_VERSION=24.04\nOS_PRETTY=Ubuntu 24.04.2 LTS\n", "", 0
			case strings.Contains(c, " version "):
				return "sing-box version 1.14.9-u.1\n", "", 0
			case strings.Contains(c, "ufw status"):
				return "Status: active\n", "", 0
			case strings.HasPrefix(c, "ufw allow "):
				return "Rule added\n", "", 0
			case strings.Contains(c, "ss -uln"):
				return "UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n", "", 0
			case strings.Contains(c, "reboot-required"):
				return "no\n", "", 0
			case strings.Contains(c, " check -c "):
				return "", "", 0
			case strings.HasPrefix(c, "systemctl restart "):
				active = true
				return "", "", 0
			case strings.HasPrefix(c, "systemctl is-active "):
				if active {
					return "active\n", "", 0
				}
				return "inactive\n", "", 3
			case strings.Contains(c, "cp -p ") && strings.Contains(c, p.ConfigPath):
				_ = os.MkdirAll(p.ConfigDir, 0o700)
				entries, _ := os.ReadDir(p.StagingDir)
				for _, e := range entries {
					if strings.HasPrefix(e.Name(), "u-sing-box-config-") {
						src := filepath.Join(p.StagingDir, e.Name())
						if data, err := os.ReadFile(src); err == nil {
							_ = os.WriteFile(p.ConfigPath, data, 0o600)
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
			t.Fatalf("NewMockServer %s: %v", name, err)
		}
		return srv, p
	}
	_ = os.MkdirAll(filepath.Join(tmp, "ssh-ru"), 0o700)
	_ = os.MkdirAll(filepath.Join(tmp, "ssh-nl"), 0o700)

	ruSSH, ruPaths := makeMockVPS("ru")
	defer ruSSH.Close()
	nlSSH, nlPaths := makeMockVPS("nl")
	defer nlSSH.Close()

	localBin := filepath.Join(tmp, "u-sing-box")
	_ = os.WriteFile(localBin, []byte("mock-u-sing-box-binary"), 0o755)

	passphrase := ""
	runCLI := func(paths *ops.ProxyPaths, args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "e2e")
		app.Out = &out
		app.Err = &errBuf
		app.WARPAPIBaseURL = warpAPI.URL
		app.ProxyPathsOverride = paths
		app.HealthcheckWaitOverride = 15 * time.Millisecond
		app.Passphrase = passphrase
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	must := func(paths *ops.ProxyPaths, args ...string) string {
		t.Helper()
		out, err := runCLI(paths, args...)
		if err != nil {
			t.Fatalf("awgmesh %v failed: %v\nstdout:\n%s", args, err, out)
		}
		return out
	}

	// 1. Initialize & add both servers with strict pinned fingerprints
	must(nil, "init", "--name", "main-vpn")
	must(nil, "server", "add", "ru-vps", "--host", ruSSH.Host, "--port", strconv.Itoa(ruSSH.Port), "--user", "ubuntu", "--key-path", ruSSH.ClientKey, "--fingerprint", ruSSH.Fingerprint, "--role", "entry", "--probe")
	must(nil, "server", "add", "nl-vps", "--host", nlSSH.Host, "--port", strconv.Itoa(nlSSH.Port), "--user", "ubuntu", "--key-path", nlSSH.ClientKey, "--fingerprint", nlSSH.Fingerprint, "--role", "exit", "--probe")

	// 2. Add inbounds (RU: awg31, NL: plain)
	must(nil, "inbound", "add", "ru-vps", "ru-awg-in", "--port", "51820", "--subnet", "10.10.0.0/24", "--mode", "awg31", "--preset", "rf-strict")
	must(nil, "inbound", "add", "nl-vps", "nl-awg-in", "--port", "51820", "--subnet", "10.20.0.0/24", "--mode", "plain", "--mtu", "1180")

	// 3. Register independent WARP accounts on RU (--obfuscate) and NL (plain + IPv6)
	must(nil, "outbound", "generate-warp", "ru-vps", "ru-warp", "--obfuscate")
	must(nil, "outbound", "generate-warp", "nl-vps", "nl-warp", "--ipv6")

	// 4. Add two server links from RU -> NL via ru-warp detour
	must(nil, "outbound", "add-link", "ru-vps", "link-nl-direct", "--to-server", "nl-vps", "--to-inbound", "nl-awg-in", "--detour", "ru-warp", "--mtu", "1180")
	must(nil, "outbound", "add-link", "ru-vps", "link-nl-warp", "--to-server", "nl-vps", "--to-inbound", "nl-awg-in", "--detour", "ru-warp", "--mtu", "1180")

	// 5. Add routes on RU and NL
	must(nil, "route", "add", "ru-vps", "r-ru-warp", "--inbound", "ru-awg-in", "--profile", "warp", "--outbound", "ru-warp")
	must(nil, "route", "add", "ru-vps", "r-nl-direct", "--inbound", "ru-awg-in", "--profile", "nl-direct", "--outbound", "link-nl-direct")
	must(nil, "route", "add", "ru-vps", "r-nl-warp", "--inbound", "ru-awg-in", "--profile", "nl-warp", "--outbound", "link-nl-warp")
	must(nil, "route", "add", "nl-vps", "nl-r-direct", "--inbound", "nl-awg-in", "--source-cidr", "10.20.0.2/32", "--outbound", "direct")
	must(nil, "route", "add", "nl-vps", "nl-r-warp", "--inbound", "nl-awg-in", "--source-cidr", "10.20.0.3/32", "--outbound", "nl-warp")

	// 6. Add alice's 3-profile bundle and export .conf + QR PNGs
	exportDir := filepath.Join(tmp, "alice-out")
	must(nil, "client", "add-bundle", "alice", "--server", "ru-vps", "--inbound", "ru-awg-in", "--profiles", "warp,nl-direct,nl-warp", "--export-dir", exportDir, "--qr")

	// 7. Validate & render graph
	must(nil, "validate")
	graphOut := must(nil, "graph")
	if !strings.Contains(graphOut, "ru-vps") || !strings.Contains(graphOut, "nl-vps") {
		t.Fatalf("unexpected graph output:\n%s", graphOut)
	}

	// 8. Verify compiled configs use EXCLUSIVELY "type": "awg" (never "type": "wireguard") and redact secrets on stdout
	ruRendered := must(nil, "proxy", "render", "ru-vps")
	nlRendered := must(nil, "proxy", "render", "nl-vps")
	for name, cfg := range map[string]string{"ru-vps": ruRendered, "nl-vps": nlRendered} {
		if strings.Contains(cfg, `"type": "wireguard"`) {
			t.Fatalf("INVARIANT VIOLATION: %s rendered forbidden wireguard type", name)
		}
		if !strings.Contains(cfg, `"type": "awg"`) || !strings.Contains(cfg, `"<redacted>"`) {
			t.Fatalf("expected type=awg and <redacted> in %s output:\n%s", name, cfg)
		}
	}

	// 9. Deploy & verify sync + doctor on both servers
	must(&ruPaths, "proxy", "deploy", "ru-vps", "--binary", localBin, "--sysctl")
	must(&nlPaths, "proxy", "deploy", "nl-vps", "--binary", localBin)
	diffRU := must(&ruPaths, "proxy", "diff", "ru-vps")
	if !strings.Contains(diffRU, "IN SYNC") {
		t.Fatalf("expected ru-vps IN SYNC, got:\n%s", diffRU)
	}
	docRU := must(&ruPaths, "doctor", "--server", "ru-vps")
	if !strings.Contains(docRU, "ALL CHECKS PASSED") {
		t.Fatalf("expected doctor ru-vps pass, got:\n%s", docRU)
	}

	// 10. Encrypt network.json at rest (Argon2id + AES-256-GCM), run commands transparently, then decrypt
	// Decrypting plaintext must fail immediately even without a passphrase.
	passphrase = ""
	if _, err := runCLI(nil, "state", "decrypt"); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatalf("expected immediate not-encrypted error on plaintext state decrypt, got: %v", err)
	}

	passphrase = "ultra-strong-e2e-passphrase"
	must(nil, "state", "encrypt")
	if enc, err := state.IsEncryptedFile(stateFile); err != nil || !enc {
		t.Fatalf("expected encrypted state file, enc=%v err=%v", enc, err)
	}
	// Encrypting an already-encrypted file must fail immediately even without a passphrase.
	passphrase = ""
	if _, err := runCLI(nil, "state", "encrypt"); err == nil || !strings.Contains(err.Error(), "already encrypted") {
		t.Fatalf("expected immediate already-encrypted error, got: %v", err)
	}
	passphrase = "ultra-strong-e2e-passphrase"

	// Revoke alice-warp while state file is encrypted — transparent decrypt + re-encrypt!
	must(nil, "client", "revoke", "alice-warp")
	if enc, _ := state.IsEncryptedFile(stateFile); !enc {
		t.Fatal("state file lost encryption after transparent save!")
	}
	must(nil, "state", "decrypt")
	if enc, _ := state.IsEncryptedFile(stateFile); enc {
		t.Fatal("expected state file to be decrypted")
	}

	// Verify revoked client peer is removed from ru-vps rendered config
	ruAfterRevoke := must(nil, "proxy", "render", "ru-vps")
	if strings.Contains(ruAfterRevoke, "10.10.0.2/32") {
		t.Fatalf("revoked client IP 10.10.0.2/32 still present in ru-vps config!")
	}
}
