package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/binary"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

// TestZeroImplicitServerConnections proves that NO offline or state-management command—including
// `u-vpnet doctor` with no flags and `u-vpnet server add` without `--probe`—ever dials a server.
func TestZeroImplicitServerConnections(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	fp1, _ := sshclient.GenerateRandomFingerprint()
	fp2, _ := sshclient.GenerateRandomFingerprint()

	runOffline := func(pass string, args ...string) (string, error) {
		t.Helper()
		var out, errBuf bytes.Buffer
		app := NewApp("test", "audit")
		app.Out = &out
		app.Err = &errBuf
		app.Passphrase = pass
		app.DialServerFunc = func(ctx context.Context, net *state.Network, srv *state.Server) (sshclient.Runner, error) {
			t.Fatalf("SECURITY VIOLATION: command %v implicitly dialed server %q (%s)!", args, srv.ID, srv.Host)
			return nil, errors.New("implicit dial forbidden")
		}
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	mustOffline := func(pass string, args ...string) string {
		t.Helper()
		out, err := runOffline(pass, args...)
		if err != nil {
			t.Fatalf("u-vpnet %v failed: %v\n%s", args, err, out)
		}
		return out
	}

	// Write a sample external .conf for offline import.
	extPriv, _, _ := crypto.GenerateKeyPair()
	_, extPeerPub, _ := crypto.GenerateKeyPair()
	extConfPath := filepath.Join(tmp, "ext.conf")
	extConf := "[Interface]\nPrivateKey = " + extPriv + "\nAddress = 10.66.0.2/32\nMTU = 1280\n\n[Peer]\nPublicKey = " + extPeerPub + "\nEndpoint = 198.51.100.99:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
	if err := os.WriteFile(extConfPath, []byte(extConf), 0o600); err != nil {
		t.Fatal(err)
	}

	mustOffline("", "init", "--name", "offline-audit")
	mustOffline("", "server", "add", "ru-vps", "--host", "198.51.100.10", "--user", "ubuntu", "--fingerprint", fp1, "--role", "entry")
	mustOffline("", "server", "add", "nl-vps", "--host", "203.0.113.20", "--user", "ubuntu", "--fingerprint", fp2, "--role", "exit")
	mustOffline("", "server", "list")
	mustOffline("", "server", "list", "--json")
	mustOffline("", "inbound", "add", "ru-vps", "ru-in", "--port", "51820", "--subnet", "10.10.0.0/24", "--mode", "awg31")
	mustOffline("", "inbound", "add", "nl-vps", "nl-in", "--port", "51820", "--subnet", "10.20.0.0/24", "--mode", "plain", "--mtu", "1180")
	mustOffline("", "inbound", "list", "ru-vps")
	mustOffline("", "outbound", "import", "ru-vps", "ru-ext", "--from", extConfPath, "--kind", "custom", "--obfuscate")
	mustOffline("", "outbound", "add-link", "ru-vps", "link-nl", "--to-server", "nl-vps", "--to-inbound", "nl-in", "--detour", "ru-ext", "--mtu", "1180")
	mustOffline("", "outbound", "list", "ru-vps")
	mustOffline("", "route", "add", "ru-vps", "r-ext", "--inbound", "ru-in", "--profile", "ext", "--outbound", "ru-ext")
	mustOffline("", "route", "add", "ru-vps", "r-nl", "--inbound", "ru-in", "--profile", "nl", "--outbound", "link-nl")
	mustOffline("", "route", "list", "ru-vps")
	exportDir := filepath.Join(tmp, "exported-clients")
	mustOffline("", "client", "add-bundle", "alice", "--server", "ru-vps", "--inbound", "ru-in", "--profiles", "ext,nl", "--export-dir", exportDir)
	mustOffline("", "client", "list")
	mustOffline("", "client", "list", "--json")
	mustOffline("", "client", "export", "alice-ext", "--out-dir", exportDir)
	mustOffline("", "validate")
	mustOffline("", "validate", "--json")
	mustOffline("", "graph")
	mustOffline("", "graph", "--format", "dot")
	// CRITICAL: `u-vpnet doctor` with NO flags MUST be 100% offline!
	docOut := mustOffline("", "doctor")
	if !strings.Contains(docOut, "ALL CHECKS PASSED") {
		t.Fatalf("expected offline doctor pass, got:\n%s", docOut)
	}
	mustOffline("", "doctor", "--json")
	mustOffline("", "proxy", "render", "ru-vps")
	mustOffline("", "proxy", "render", "nl-vps")

	// Doctor flag & arg safety: positional args, --check-warp without --server/--all, and --server+--all conflict must fail before dialing.
	if _, err := runOffline("", "doctor", "ru-vps"); err == nil {
		t.Fatal("expected error for doctor with unexpected positional argument")
	}
	if _, err := runOffline("", "doctor", "--check-warp"); err == nil {
		t.Fatal("expected error for doctor --check-warp without --server or --all")
	}
	if _, err := runOffline("", "doctor", "--server", "ru-vps", "--all"); err == nil {
		t.Fatal("expected error for doctor --server with --all")
	}

	// Encrypt / revoke / decrypt offline.
	mustOffline("audit-pass-123", "state", "encrypt")
	mustOffline("audit-pass-123", "client", "revoke", "alice-ext")
	mustOffline("audit-pass-123", "state", "decrypt")
}

// TestZeroSecretLeakageAcrossAllCommands populates a state with distinct secrets and asserts that
// NONE of them ever appear in stdout, stderr, or errors across every inspection/diagnostic/diff command.
func TestZeroSecretLeakageAcrossAllCommands(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	remoteRoot := filepath.Join(tmp, "remote")
	paths := ops.ProxyPaths{
		BinaryPath:  filepath.Join(remoteRoot, "usr/local/bin/u-sing-box"),
		ConfigDir:   filepath.Join(remoteRoot, "etc/u-sing-box"),
		ConfigPath:  filepath.Join(remoteRoot, "etc/u-sing-box/config.json"),
		ServiceName: "u-sing-box",
		StagingDir:  filepath.Join(remoteRoot, "tmp"),
	}
	_ = os.MkdirAll(paths.ConfigDir, 0o700)

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "OS_ID="):
			return "ARCH=x86_64\nKERNEL=6.8.0-52-generic\nHOSTNAME=ru-vps\nOS_ID=ubuntu\nOS_VERSION=24.04\nOS_PRETTY=Ubuntu 24.04.2 LTS\n", "", 0
		case strings.Contains(c, " version "):
			return "sing-box version 1.14.9-u.1\n", "", 0
		case strings.HasPrefix(c, "systemctl is-active "):
			return "active\n", "", 0
		case strings.Contains(c, "ss -uln"):
			return "UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n", "", 0
		case strings.Contains(c, "reboot-required"):
			return "no\n", "", 0
		default:
			return "", "", 0
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Build network with known secrets.
	inPriv, inPub, _ := crypto.GenerateKeyPair()
	hpk, _ := crypto.GenerateRandomKey32()
	wPriv, wPub, _ := crypto.GenerateKeyPair()
	_, wPeerPub, _ := crypto.GenerateKeyPair()
	clPriv, clPub, _ := crypto.GenerateKeyPair()
	clPSK, _ := crypto.GenerateRandomKey32()

	const sentinelWARPAccount = "aaaa1111-2222-3333-4444-555566667777"
	const sentinelWARPToken = "tok-super-secret-warp-token-987654321"
	const sentinelPassphrase = "super-secret-state-passphrase-xyz"
	const sentinelSSHPassword = "super-secret-ssh-password-777"

	netState := state.NewNetwork("leak-audit", state.EngineTypeUSingBox)
	netState.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Role: "entry",
			Host: srv.Host,
			SSH: state.SSHConfig{
				Port:               srv.Port,
				User:               "ubuntu",
				KeyPath:            srv.ClientKey,
				Password:           sentinelSSHPassword,
				HostKeyFingerprint: srv.Fingerprint,
			},
			Inbounds: []state.Inbound{
				{
					ID:              "ru-in",
					ObfuscationMode: state.ObfuscationAWG31,
					ListenPort:      51820,
					Subnet:          "10.10.0.0/24",
					Address:         "10.10.0.1/24",
					MTU:             1280,
					PrivateKey:      inPriv,
					PublicKey:       inPub,
					AWG: &state.AWGServerConfig{
						S1: 20, S2: 20, S3: 20, S4: 20,
						H1: "1", H2: "2", H3: "3", H4: "4",
						HeaderProtectionKey: hpk,
						RandomTrailers:      true,
					},
				},
			},
			Outbounds: []state.Outbound{
				{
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
						PublicKey:  wPeerPub,
						AllowedIPs: []string{"0.0.0.0/0", "::/0"},
						Reserved:   state.ReservedBytes{225, 243, 217},
					},
					WARPMeta: &state.WARPMeta{
						AccountID: sentinelWARPAccount,
						Token:     sentinelWARPToken,
						ClientID:  "4fPZ",
					},
				},
			},
			Routes: []state.Route{
				{ID: "r1", InboundID: "ru-in", MatchProfiles: []string{"warp"}, TargetOutbound: "ru-warp"},
			},
		},
	}
	netState.Clients = []state.Client{
		{
			ID:           "alice-warp",
			User:         "alice",
			Profile:      "warp",
			ServerID:     "ru-vps",
			InboundID:    "ru-in",
			Address:      "10.10.0.2/32",
			MTU:          1220,
			PrivateKey:   clPriv,
			PublicKey:    clPub,
			PreSharedKey: clPSK,
		},
	}

	if err := state.SaveWithPassphrase(stateFile, netState, func(n *state.Network) error {
		return validator.Validate(n).Err()
	}, sentinelPassphrase, true); err != nil {
		t.Fatalf("SaveWithPassphrase: %v", err)
	}

	// Place a drifted remote config containing an old private key to verify `proxy diff` masks BOTH local & remote!
	oldRemotePriv, _, _ := crypto.GenerateKeyPair()
	if err := os.WriteFile(paths.ConfigPath, []byte(`{"endpoints":[{"type":"awg","private_key":"`+oldRemotePriv+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	secrets := map[string]string{
		"inbound.private_key":           inPriv,
		"inbound.header_protection_key": hpk,
		"warp.private_key":              wPriv,
		"warp.account_id":               sentinelWARPAccount,
		"warp.token":                    sentinelWARPToken,
		"client.private_key":            clPriv,
		"client.pre_shared_key":         clPSK,
		"remote.private_key":            oldRemotePriv,
		"state.passphrase":              sentinelPassphrase,
		"ssh.password":                  sentinelSSHPassword,
	}

	assertNoLeaks := func(label, stdout, stderr string, err error) {
		t.Helper()
		combined := stdout + "\n" + stderr
		if err != nil {
			combined += "\n" + err.Error()
		}
		for name, sec := range secrets {
			if strings.Contains(combined, sec) {
				t.Fatalf("SECRET LEAK in %s: %s (%q) appeared in output!\n%s", label, name, sec, combined)
			}
		}
	}

	commands := [][]string{
		{"server", "list"},
		{"server", "list", "--json"},
		{"inbound", "list", "ru-vps"},
		{"outbound", "list", "ru-vps"},
		{"route", "list", "ru-vps"},
		{"client", "list"},
		{"client", "list", "--json"},
		{"validate"},
		{"validate", "--json"},
		{"graph"},
		{"graph", "--format", "dot"},
		{"doctor"},
		{"doctor", "--json"},
		{"doctor", "--server", "ru-vps"},
		{"doctor", "--server", "ru-vps", "--json"},
		{"proxy", "render", "ru-vps"},
		{"proxy", "diff", "ru-vps"},
		{"proxy", "diff", "ru-vps", "--json"},
	}

	for _, args := range commands {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "leak-audit")
		app.Out = &out
		app.Err = &errBuf
		app.Passphrase = sentinelPassphrase
		app.ProxyPathsOverride = &paths
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		if err != nil {
			t.Fatalf("command %v unexpectedly failed: %v\nstdout: %s\nstderr: %s", args, err, out.String(), errBuf.String())
		}
		assertNoLeaks(strings.Join(args, " "), out.String(), errBuf.String(), err)
	}

	// Also verify duplicate WARP account_id validation error does NOT leak the raw account_id!
	wPriv2, wPub2, _ := crypto.GenerateKeyPair()
	netState.Servers[0].Outbounds = append(netState.Servers[0].Outbounds, state.Outbound{
		ID:              "ru-warp-dup",
		Kind:            state.OutboundKindWARP,
		ObfuscationMode: state.ObfuscationPlain,
		MTU:             1280,
		PrivateKey:      wPriv2,
		PublicKey:       wPub2,
		Address:         []string{"172.16.0.3/32"},
		Peer: &state.OutboundPeer{
			Address:    "162.159.193.10",
			Port:       2408,
			PublicKey:  wPeerPub,
			AllowedIPs: []string{"0.0.0.0/0", "::/0"},
		},
		WARPMeta: &state.WARPMeta{
			AccountID: sentinelWARPAccount,
			Token:     sentinelWARPToken,
		},
	})
	vres := validator.Validate(netState)
	if !vres.HasErrors() {
		t.Fatal("expected duplicate WARP account_id validation error")
	}
	assertNoLeaks("duplicate WARP validator error", "", "", vres.Err())
}

type failRoundTripper struct {
	t *testing.T
}

func (f failRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Fatalf("SECURITY VIOLATION: unexpected external HTTP request to %s", r.URL.String())
	return nil, errors.New("external HTTP forbidden")
}

// TestZeroExtraneousLocalFilesAndZeroImplicitHTTP proves:
//  1. `proxy deploy --binary <local>` makes ZERO HTTP requests and creates ZERO cache files.
//  2. `proxy deploy --release <tag>` downloads into an ephemeral temp dir and cleans it up after deploy,
//     leaving ZERO persistent cache files in HOME/.cache or XDG_CACHE_HOME.
//  3. `state encrypt` wipes any .bak file and leaves zero .tmp files.
//  4. `client export --out-dir` creates only <id>.conf (0600) with zero .tmp files.
func TestZeroExtraneousLocalFilesAndZeroImplicitHTTP(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	fakeCache := filepath.Join(tmp, "xdg-cache")
	_ = os.MkdirAll(fakeHome, 0o700)
	_ = os.MkdirAll(fakeCache, 0o700)
	t.Setenv("HOME", fakeHome)
	t.Setenv("XDG_CACHE_HOME", fakeCache)

	stateDir := filepath.Join(tmp, "state")
	_ = os.MkdirAll(stateDir, 0o700)
	stateFile := filepath.Join(stateDir, "network.json")

	remoteRoot := filepath.Join(tmp, "remote")
	paths := ops.ProxyPaths{
		BinaryPath:  filepath.Join(remoteRoot, "usr/local/bin/u-sing-box"),
		ConfigDir:   filepath.Join(remoteRoot, "etc/u-sing-box"),
		ConfigPath:  filepath.Join(remoteRoot, "etc/u-sing-box/config.json"),
		ServiceName: "u-sing-box",
		UnitPath:    filepath.Join(remoteRoot, "etc/systemd/system/u-sing-box.service"),
		StagingDir:  filepath.Join(remoteRoot, "tmp"),
	}
	_ = os.MkdirAll(paths.StagingDir, 0o700)
	_ = os.MkdirAll(filepath.Dir(paths.BinaryPath), 0o755)
	_ = os.MkdirAll(filepath.Dir(paths.UnitPath), 0o755)

	active := false
	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "ufw status"):
			return "Status: inactive\n", "", 0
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
		case strings.Contains(c, "install -m 0600") && strings.Contains(c, paths.ConfigPath):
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
		t.Fatal(err)
	}
	defer srv.Close()

	runCLI := func(prov *binary.USingBoxProvider, pass string, args ...string) error {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "files-audit")
		app.Out = &out
		app.Err = &errBuf
		app.Passphrase = pass
		app.ProxyPathsOverride = &paths
		app.HealthcheckWaitOverride = 10 * time.Millisecond
		if prov != nil {
			app.USingBoxProvider = prov
		}
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		return cmd.Execute()
	}

	if err := runCLI(nil, "", "init", "--name", "files-test"); err != nil {
		t.Fatal(err)
	}
	if err := runCLI(nil, "", "server", "add", "ru-vps", "--host", srv.Host, "--port", strconv.Itoa(srv.Port), "--user", "ubuntu", "--key-path", srv.ClientKey, "--fingerprint", srv.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := runCLI(nil, "", "inbound", "add", "ru-vps", "ru-in", "--port", "51820", "--subnet", "10.10.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := runCLI(nil, "", "client", "add", "alice", "--server", "ru-vps", "--inbound", "ru-in", "--profile", "default"); err != nil {
		t.Fatal(err)
	}

	// 1. `proxy deploy --binary <local>` MUST make ZERO HTTP requests and create ZERO cache files!
	localBin := filepath.Join(tmp, "local-u-sing-box")
	_ = os.WriteFile(localBin, []byte("mock-elf"), 0o755)
	strictProv := &binary.USingBoxProvider{
		HTTPClient: &http.Client{Transport: failRoundTripper{t: t}},
	}
	if err := runCLI(strictProv, "", "proxy", "deploy", "ru-vps", "--binary", localBin); err != nil {
		t.Fatalf("proxy deploy --binary: %v", err)
	}

	assertEmptyDir := func(dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected zero files in %s, found %v", dir, entries)
		}
	}
	assertEmptyDir(fakeHome)
	assertEmptyDir(fakeCache)

	// 2. End-to-end `proxy deploy ru-vps --release v1.0.0` downloads into an ephemeral temp dir
	//    and exercises CLI `defer art.Cleanup()`, leaving ZERO files in TMPDIR, HOME, or XDG_CACHE_HOME!
	binBytes := []byte("ELF-ephemeral-release-binary")
	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{Name: "u-sing-box/u-sing-box", Mode: 0o755, Size: int64(len(binBytes))})
	_, _ = tw.Write(binBytes)
	_ = tw.Close()
	_ = gzw.Close()
	archiveBytes := tarBuf.Bytes()

	var ghSrv *httptest.Server
	ghSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/albrys-klanky/u-sing-box/releases/tags/v1.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v1.0.0",
				"assets": []map[string]any{
					{"name": "u-sing-box-v1.0.0-linux-amd64.tar.gz", "browser_download_url": ghSrv.URL + "/bin.tar.gz"},
					{"name": "SHA256SUMS", "browser_download_url": ghSrv.URL + "/SHA256SUMS"},
				},
			})
		case "/bin.tar.gz":
			_, _ = w.Write(archiveBytes)
		case "/SHA256SUMS":
			_, _ = w.Write([]byte(crypto.SHA256Hex(archiveBytes) + "  u-sing-box-v1.0.0-linux-amd64.tar.gz\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	ephemeralTmp := filepath.Join(tmp, "ephemeral-tmpdir")
	_ = os.MkdirAll(ephemeralTmp, 0o700)
	t.Setenv("TMPDIR", ephemeralTmp)

	ephemeralProv := binary.NewUSingBoxProvider()
	ephemeralProv.HTTPClient = ghSrv.Client()
	ephemeralProv.APIBaseURL = ghSrv.URL
	if err := runCLI(ephemeralProv, "", "proxy", "deploy", "ru-vps", "--release", "v1.0.0"); err != nil {
		t.Fatalf("proxy deploy --release v1.0.0: %v", err)
	}
	assertEmptyDir(ephemeralTmp)
	assertEmptyDir(fakeHome)
	assertEmptyDir(fakeCache)

	// 3. `state encrypt` must leave ONLY encrypted network.json (zero plaintext .bak, zero .tmp)!
	if err := runCLI(nil, "strong-pass", "state", "encrypt"); err != nil {
		t.Fatalf("state encrypt: %v", err)
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "network.json" {
		t.Fatalf("expected ONLY network.json in stateDir after encrypt, got: %v", entries)
	}

	// 4. `client export --out-dir` leaves ONLY <id>.conf with 0600 and zero .tmp files!
	exportDir := filepath.Join(tmp, "export-check")
	if err := runCLI(nil, "strong-pass", "client", "export", "alice-default", "--out-dir", exportDir); err != nil {
		t.Fatalf("client export: %v", err)
	}
	var exported []string
	_ = filepath.WalkDir(exportDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			exported = append(exported, d.Name())
			info, _ := d.Info()
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 on %s, got %04o", d.Name(), info.Mode().Perm())
			}
		}
		return nil
	})
	if len(exported) != 1 || exported[0] != "alice-default.conf" {
		t.Fatalf("expected ONLY alice-default.conf in exportDir, got: %v", exported)
	}
}

func TestValidatorRejectsDangerousInputs(t *testing.T) {
	fp, _ := sshclient.GenerateRandomFingerprint()
	inPriv, inPub, _ := crypto.GenerateKeyPair()
	clPriv, clPub, _ := crypto.GenerateKeyPair()
	extPriv, extPub, _ := crypto.GenerateKeyPair()
	_, extPeerPub, _ := crypto.GenerateKeyPair()

	baseNet := func() *state.Network {
		n := state.NewNetwork("sec-test", state.EngineTypeUSingBox)
		n.Servers = []state.Server{
			{
				ID:   "ru-vps",
				Host: "198.51.100.10",
				SSH: state.SSHConfig{
					Port:               22,
					User:               "ubuntu",
					HostKeyFingerprint: fp,
				},
				Inbounds: []state.Inbound{
					{
						ID:              "ru-in",
						ObfuscationMode: state.ObfuscationPlain,
						ListenPort:      51820,
						Subnet:          "10.10.0.0/24",
						Address:         "10.10.0.1/24",
						MTU:             1280,
						PrivateKey:      inPriv,
						PublicKey:       inPub,
					},
				},
				Outbounds: []state.Outbound{
					{
						ID:              "ext1",
						Kind:            state.OutboundKindCustom,
						ObfuscationMode: state.ObfuscationPlain,
						MTU:             1280,
						PrivateKey:      extPriv,
						PublicKey:       extPub,
						Address:         []string{"10.66.0.2/32"},
						Peer: &state.OutboundPeer{
							Address:    "162.159.192.5",
							Port:       2408,
							PublicKey:  extPeerPub,
							AllowedIPs: []string{"0.0.0.0/0"},
						},
					},
				},
			},
		}
		n.Clients = []state.Client{
			{
				ID:         "alice-default",
				User:       "alice",
				ServerID:   "ru-vps",
				InboundID:  "ru-in",
				Address:    "10.10.0.2/32",
				MTU:        1220,
				PrivateKey: clPriv,
				PublicKey:  clPub,
			},
		}
		return n
	}

	// Sanity check: the unmodified base network must be 100% valid!
	if err := validator.Validate(baseNet()).Err(); err != nil {
		t.Fatalf("baseNet must be valid before mutation: %v", err)
	}

	cases := []struct {
		name           string
		wantPathSuffix string
		mutate         func(n *state.Network)
	}{
		{
			name:           "shell injection in host",
			wantPathSuffix: ".host",
			mutate:         func(n *state.Network) { n.Servers[0].Host = "198.51.100.10; rm -rf /" },
		},
		{
			name:           "newline in host",
			wantPathSuffix: ".host",
			mutate:         func(n *state.Network) { n.Servers[0].Host = "198.51.100.10\nid" },
		},
		{
			name:           "IPv6 zone newline injection in host",
			wantPathSuffix: ".host",
			mutate:         func(n *state.Network) { n.Servers[0].Host = "fe80::1%eth0\nPostUp = id" },
		},
		{
			name:           "IPv6 zone metacharacter injection in host",
			wantPathSuffix: ".host",
			mutate:         func(n *state.Network) { n.Servers[0].Host = "fe80::1%a;rm -rf /" },
		},
		{
			name:           "malformed all-numeric dotted IP in host",
			wantPathSuffix: ".host",
			mutate:         func(n *state.Network) { n.Servers[0].Host = "999.999.999.999" },
		},
		{
			name:           "shell injection in ssh user",
			wantPathSuffix: ".ssh.user",
			mutate:         func(n *state.Network) { n.Servers[0].SSH.User = "root; id" },
		},
		{
			name:           "space in ssh user",
			wantPathSuffix: ".ssh.user",
			mutate:         func(n *state.Network) { n.Servers[0].SSH.User = "ubuntu root" },
		},
		{
			name:           "leading dash option injection in ssh user",
			wantPathSuffix: ".ssh.user",
			mutate:         func(n *state.Network) { n.Servers[0].SSH.User = "-oProxyCommand=id" },
		},
		{
			name:           "dot ssh user",
			wantPathSuffix: ".ssh.user",
			mutate:         func(n *state.Network) { n.Servers[0].SSH.User = "." },
		},
		{
			name:           "dot-dot ssh user",
			wantPathSuffix: ".ssh.user",
			mutate:         func(n *state.Network) { n.Servers[0].SSH.User = ".." },
		},
		{
			name:           "dot-dot path traversal in server id",
			wantPathSuffix: ".id",
			mutate: func(n *state.Network) {
				n.Servers[0].ID = "srv..evil"
				n.Clients[0].ServerID = "srv..evil"
			},
		},
		{
			name:           "slash in client id (valid client otherwise)",
			wantPathSuffix: ".id",
			mutate:         func(n *state.Network) { n.Clients[0].ID = "../evil" },
		},
		{
			name:           "shell injection in external peer address",
			wantPathSuffix: ".peer.address",
			mutate:         func(n *state.Network) { n.Servers[0].Outbounds[0].Peer.Address = "162.159.192.5 && id" },
		},
		{
			name:           "IPv6 zone injection in external peer address",
			wantPathSuffix: ".peer.address",
			mutate:         func(n *state.Network) { n.Servers[0].Outbounds[0].Peer.Address = "fe80::1%eth0\nPostUp = id" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := baseNet()
			tc.mutate(n)
			res := validator.Validate(n)
			if !res.HasErrors() {
				t.Fatalf("expected validator to reject %s", tc.name)
			}
			matched := false
			for _, iss := range res.Errors() {
				if strings.HasSuffix(iss.Path, tc.wantPathSuffix) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected error on path suffix %q for %s, got: %v", tc.wantPathSuffix, tc.name, res.Errors())
			}
		})
	}

	// Verify safeClientConfPath defense-in-depth directly against strict validator.IsValidID allowlist.
	for _, badID := range []string{"", ".", "..", "../etc/passwd", "a..b", "foo/bar", `foo\bar`, "alice:ads", "alice\x00", "alice\nbob", "-leading"} {
		if _, err := safeClientConfPath("/tmp/out", badID); err == nil {
			t.Fatalf("expected safeClientConfPath to reject %q", badID)
		}
	}
	if got, err := safeClientConfPath("/tmp/out", "alice-default_1.0"); err != nil || filepath.Base(got) != "alice-default_1.0.conf" {
		t.Fatalf("expected safeClientConfPath to accept valid id, got path=%q err=%v", got, err)
	}
}

func TestCLISSHPasswordAndBootstrapKey(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	const sshPass = "vps-initial-password-999"

	var sawAuthKeysInstall bool
	srv, err := sshclient.NewMockServerWithOptions(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "authorized_keys"):
			sawAuthKeysInstall = true
			return "ADDED\n", "", 0
		case strings.Contains(c, "OS_PRETTY=") && strings.Contains(c, "SERVICE="):
			return "OS_PRETTY=Ubuntu 24.04.2 LTS\nKERNEL=6.8.0\nARCH=x86_64\nUPTIME=up 1h\nLOAD=0.01\nMEM=100Mi/1Gi\nDISK=1G/10G\nSERVICE=active\nREBOOT=no\n", "", 0
		default:
			return "ok\n", "", 0
		}
	}, sshclient.MockServerOptions{
		Password:         sshPass,
		DisablePublicKey: true,
	})
	if err != nil {
		t.Fatalf("NewMockServerWithOptions: %v", err)
	}
	defer srv.Close()

	runCLI := func(readPass func(string) (string, error), args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "ssh-pass")
		app.Out = &out
		app.Err = &errBuf
		app.ReadPasswordFunc = readPass
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		// Password must NEVER appear in stdout/stderr!
		if strings.Contains(out.String(), sshPass) || strings.Contains(errBuf.String(), sshPass) {
			t.Fatalf("SECURITY FAILURE: SSH password leaked in CLI output for %v", args)
		}
		return out.String(), err
	}

	if _, err := runCLI(nil, "init", "--name", "ssh-pass-test"); err != nil {
		t.Fatal(err)
	}

	// 1. `server add --save-password` prompts via ReadPasswordFunc and saves ssh.password into network.json.
	if _, err := runCLI(func(prompt string) (string, error) {
		return sshPass, nil
	}, "server", "add", "vps1",
		"--host", srv.Host,
		"--port", strconv.Itoa(srv.Port),
		"--user", "root",
		"--fingerprint", srv.Fingerprint,
		"--save-password",
	); err != nil {
		t.Fatalf("server add --save-password: %v", err)
	}

	loaded, err := state.Load(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	s1, _ := loaded.FindServer("vps1")
	if s1 == nil || s1.SSH.Password != sshPass {
		t.Fatalf("expected ssh.password to be saved in state, got %+v", s1)
	}

	// 2. `server list --json` MUST redact ssh.password!
	listJSON, err := runCLI(nil, "server", "list", "--json")
	if err != nil {
		t.Fatalf("server list --json: %v", err)
	}
	if strings.Contains(listJSON, sshPass) || !strings.Contains(listJSON, `"<redacted>"`) {
		t.Fatalf("expected redacted password in server list --json, got:\n%s", listJSON)
	}

	// 3. `server status vps1` connects automatically using stored ssh.password.
	statusOut, err := runCLI(nil, "server", "status", "vps1")
	if err != nil || !strings.Contains(statusOut, "Ubuntu 24.04.2 LTS") {
		t.Fatalf("server status with stored password failed: err=%v out=%s", err, statusOut)
	}

	// 4a. Refusing to clear stored password if --set-key-path does not exist locally.
	pubPath := filepath.Join(tmp, "id_ed25519.pub")
	const validPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@u-vpnet\n"
	if err := os.WriteFile(pubPath, []byte(validPub), 0o600); err != nil {
		t.Fatal(err)
	}
	missingKey := filepath.Join(tmp, "does-not-exist")
	if _, err := runCLI(nil, "server", "bootstrap-key", "vps1",
		"--pub-key", pubPath,
		"--set-key-path", missingKey,
		"--clear-password",
	); err == nil || !strings.Contains(err.Error(), "not a readable local file") {
		t.Fatalf("expected missing --set-key-path error, got: %v", err)
	}
	loaded, err = state.Load(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	s1, _ = loaded.FindServer("vps1")
	if s1.SSH.Password != sshPass {
		t.Fatal("stored ssh.password must remain intact when --set-key-path check fails")
	}

	// 4b. `server bootstrap-key vps1 --pub-key <file> --set-key-path <key> --clear-password`
	bootOut, err := runCLI(nil, "server", "bootstrap-key", "vps1",
		"--pub-key", pubPath,
		"--set-key-path", srv.ClientKey,
		"--clear-password",
	)
	if err != nil {
		t.Fatalf("server bootstrap-key: %v", err)
	}
	if !strings.Contains(bootOut, "Cleared stored ssh.password in network.json") {
		t.Fatalf("expected Cleared stored ssh.password message, got:\n%s", bootOut)
	}
	if !sawAuthKeysInstall {
		t.Fatal("expected authorized_keys install command to execute")
	}
	loaded, err = state.Load(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	s1, _ = loaded.FindServer("vps1")
	if s1.SSH.Password != "" || s1.SSH.KeyPath != srv.ClientKey {
		t.Fatalf("expected password cleared and key_path updated, got %+v", s1.SSH)
	}

	// 4c. Running --clear-password again when no password is stored must NOT claim it cleared one.
	bootOut2, err := runCLI(func(prompt string) (string, error) {
		return sshPass, nil
	}, "--ask-pass", "server", "bootstrap-key", "vps1",
		"--pub-key", pubPath,
		"--clear-password",
	)
	if err != nil {
		t.Fatalf("second server bootstrap-key: %v", err)
	}
	if strings.Contains(bootOut2, "Cleared stored ssh.password") {
		t.Fatalf("must not claim password was cleared when none was stored:\n%s", bootOut2)
	}

	// 5. After clearing stored password, `--ask-pass` prompts and authenticates without saving password!
	statusOut2, err := runCLI(func(prompt string) (string, error) {
		return sshPass, nil
	}, "--ask-pass", "server", "status", "vps1")
	if err != nil || !strings.Contains(statusOut2, "Ubuntu 24.04.2 LTS") {
		t.Fatalf("server status --ask-pass failed: err=%v out=%s", err, statusOut2)
	}
}
