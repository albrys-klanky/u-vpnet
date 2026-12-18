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

	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

func TestPhase5WARPAndClientBundleCLI(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	var seq atomic.Int32

	warpAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0a2158/reg":
			n := seq.Add(1)
			id := fmt.Sprintf("11111111-2222-3333-4444-55555555555%d", n)
			resp := map[string]any{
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
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodPatch:
			_, _ = w.Write([]byte(`{"warp_enabled":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer warpAPI.Close()

	sshSrv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		if strings.Contains(cmd, "ping -c 1") {
			return "OK 188.114.96.1:2408 11.4\nFAIL 162.159.192.5:2408 0\n", "", 0
		}
		return "ok\n", "", 0
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer sshSrv.Close()

	runCLI := func(args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "phase5")
		app.Out = &out
		app.Err = &errBuf
		app.WARPAPIBaseURL = warpAPI.URL
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	if _, err := runCLI("init", "--name", "p5-net"); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := runCLI("server", "add", "ru-vps",
		"--host", sshSrv.Host, "--port", strconv.Itoa(sshSrv.Port),
		"--user", "ubuntu", "--key-path", sshSrv.ClientKey, "--fingerprint", sshSrv.Fingerprint, "--role", "entry",
	); err != nil {
		t.Fatalf("server add ru-vps: %v", err)
	}
	nlFP, _ := sshclient.GenerateRandomFingerprint()
	if _, err := runCLI("server", "add", "nl-vps",
		"--host", "203.0.113.20", "--port", "22",
		"--user", "ubuntu", "--fingerprint", nlFP, "--role", "exit",
	); err != nil {
		t.Fatalf("server add nl-vps: %v", err)
	}
	if _, err := runCLI("inbound", "add", "ru-vps", "ru-awg-in", "--port", "51820", "--subnet", "10.10.0.0/24", "--mode", "awg31"); err != nil {
		t.Fatalf("inbound add ru-vps: %v", err)
	}
	if _, err := runCLI("inbound", "add", "nl-vps", "nl-awg-in", "--port", "51820", "--subnet", "10.20.0.0/24", "--mode", "plain", "--mtu", "1180"); err != nil {
		t.Fatalf("inbound add nl-vps: %v", err)
	}

	// Generate RU WARP with --obfuscate --via-server ru-vps --probe
	out, err := runCLI("outbound", "generate-warp", "ru-vps", "ru-warp", "--obfuscate", "--via-server", "ru-vps", "--probe")
	if err != nil {
		t.Fatalf("generate-warp ru-vps: %v\n%s", err, out)
	}
	if !strings.Contains(out, "mode=client_only") || !strings.Contains(out, "188.114.96.1:2408") {
		t.Fatalf("unexpected ru-warp output:\n%s", out)
	}

	// Generate NL WARP (plain, distinct account_id!)
	if _, err := runCLI("outbound", "generate-warp", "nl-vps", "nl-warp", "--ipv6"); err != nil {
		t.Fatalf("generate-warp nl-vps: %v", err)
	}

	// Server links + routes
	if _, err := runCLI("outbound", "add-link", "ru-vps", "link-nl-direct", "--to-server", "nl-vps", "--to-inbound", "nl-awg-in", "--detour", "ru-warp", "--mtu", "1180"); err != nil {
		t.Fatalf("add-link direct: %v", err)
	}
	if _, err := runCLI("outbound", "add-link", "ru-vps", "link-nl-warp", "--to-server", "nl-vps", "--to-inbound", "nl-awg-in", "--detour", "ru-warp", "--mtu", "1180"); err != nil {
		t.Fatalf("add-link warp: %v", err)
	}
	if _, err := runCLI("route", "add", "ru-vps", "r-warp", "--inbound", "ru-awg-in", "--profile", "warp", "--outbound", "ru-warp"); err != nil {
		t.Fatalf("route warp: %v", err)
	}
	if _, err := runCLI("route", "add", "ru-vps", "r-nl-direct", "--inbound", "ru-awg-in", "--profile", "nl-direct", "--outbound", "link-nl-direct"); err != nil {
		t.Fatalf("route nl-direct: %v", err)
	}
	if _, err := runCLI("route", "add", "ru-vps", "r-nl-warp", "--inbound", "ru-awg-in", "--profile", "nl-warp", "--outbound", "link-nl-warp"); err != nil {
		t.Fatalf("route nl-warp: %v", err)
	}

	// client add-bundle with automatic cascade MTU + immediate .conf export
	bundleDir := filepath.Join(tmp, "alice-bundle")
	out, err = runCLI("client", "add-bundle", "alice",
		"--server", "ru-vps", "--inbound", "ru-awg-in",
		"--profiles", "warp,nl-direct,nl-warp",
		"--export-dir", bundleDir,
	)
	if err != nil {
		t.Fatalf("client add-bundle: %v\n%s", err, out)
	}
	loadedBundle, err := state.Load(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	clWarp, _ := loadedBundle.FindClient("alice-warp")
	clNLDirect, _ := loadedBundle.FindClient("alice-nl-direct")
	clNLWarp, _ := loadedBundle.FindClient("alice-nl-warp")
	if clWarp == nil || clNLDirect == nil || clNLWarp == nil {
		t.Fatalf("missing bundle clients:\n%s", out)
	}
	if clWarp.MTU >= 1220 || clWarp.MTU <= clNLDirect.MTU || clNLDirect.MTU != clNLWarp.MTU || clNLWarp.MTU < validator.MinSupportedMTU {
		t.Fatalf("expected strictly decreasing AWG-aware cascade MTUs (warp < 1220, nl-direct == nl-warp < warp), got warp=%d nl-direct=%d nl-warp=%d\n%s",
			clWarp.MTU, clNLDirect.MTU, clNLWarp.MTU, out)
	}
	for _, name := range []string{"alice-warp.conf", "alice-nl-direct.conf", "alice-nl-warp.conf"} {
		info, err := os.Stat(filepath.Join(bundleDir, name))
		if err != nil || info.Size() == 0 {
			t.Fatalf("expected exported bundle file %s: err=%v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %04o", name, info.Mode().Perm())
		}
	}

	// Pre-flight validation in generate-warp must reject bad inputs BEFORE hitting WARP API.
	callsBefore := seq.Load()
	if _, err := runCLI("outbound", "generate-warp", "ru-vps", "ru-warp"); err == nil {
		t.Fatal("expected duplicate outbound ID rejection")
	}
	if _, err := runCLI("outbound", "generate-warp", "ru-vps", "w-bad-ep", "--endpoint", "1.2.3.4:0"); err == nil {
		t.Fatal("expected port 0 --endpoint rejection")
	}
	if _, err := runCLI("outbound", "generate-warp", "ru-vps", "w-both", "--proxy", "socks5://127.0.0.1:1080", "--via-server", "ru-vps"); err == nil {
		t.Fatal("expected mutual exclusion of --proxy and --via-server")
	}
	if seq.Load() != callsBefore {
		t.Fatalf("generate-warp called WARP API %d times despite pre-flight validation errors", seq.Load()-callsBefore)
	}

	// client add-bundle rejects duplicate/empty profiles.
	if _, err := runCLI("client", "add-bundle", "bob", "--server", "ru-vps", "--inbound", "ru-awg-in", "--profiles", "warp,warp"); err == nil {
		t.Fatal("expected duplicate profile rejection in client add-bundle")
	}
	if _, err := runCLI("client", "add-bundle", "bob", "--server", "ru-vps", "--inbound", "ru-awg-in", "--profiles", "warp, ,nl-warp"); err == nil {
		t.Fatal("expected empty profile rejection in client add-bundle")
	}

	// Validate full network
	if _, err := runCLI("validate"); err != nil {
		t.Fatalf("validate: %v", err)
	}
}
