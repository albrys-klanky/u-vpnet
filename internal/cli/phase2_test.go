package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

func phase2FP(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func writeTestWARPConf(t *testing.T, dir, name string) string {
	t.Helper()
	priv, _, _ := crypto.GenerateKeyPair()
	_, peerPub, _ := crypto.GenerateKeyPair()
	content := `[Interface]
PrivateKey = ` + priv + `
Address = 172.16.0.2/32
MTU = 1280
ClientID = 4fPZ

[Peer]
PublicKey = ` + peerPub + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 162.159.192.5:2408
PersistentKeepalive = 25
`
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPhase2InboundOutboundRouteClientAndRender(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "network.json")
	ruWarpConf := writeTestWARPConf(t, dir, "ru-warp.conf")
	nlWarpConf := writeTestWARPConf(t, dir, "nl-warp.conf")

	// Seed two servers in state (server add CLI arrives in Phase 3).
	net := state.NewNetwork("phase2-net", state.EngineTypeUSingBox)
	net.Servers = []state.Server{
		{
			ID: "ru-vps", Role: "entry", Host: "198.51.100.10",
			SSH: state.SSHConfig{Port: 22, User: "ubuntu", HostKeyFingerprint: phase2FP("ru-vps")},
		},
		{
			ID: "nl-vps", Role: "exit", Host: "203.0.113.20",
			SSH: state.SSHConfig{Port: 22, User: "ubuntu", HostKeyFingerprint: phase2FP("nl-vps")},
		},
	}
	if err := state.Save(statePath, net, func(n *state.Network) error { return validator.Validate(n).Err() }); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	runPhase1CLI(t, statePath, "inbound", "add", "ru-vps", "ru-awg-in",
		"--port", "51820", "--subnet", "10.10.0.0/24", "--mode", "awg31", "--preset", "rf-strict", "--mtu", "1280")
	runPhase1CLI(t, statePath, "inbound", "add", "nl-vps", "nl-awg-in",
		"--port", "51820", "--subnet", "10.20.0.0/24", "--mode", "plain", "--mtu", "1180")

	runPhase1CLI(t, statePath, "outbound", "import", "ru-vps", "ru-warp",
		"--from", ruWarpConf, "--kind", "warp", "--obfuscate")
	runPhase1CLI(t, statePath, "outbound", "import", "nl-vps", "nl-warp",
		"--from", nlWarpConf, "--kind", "warp")

	runPhase1CLI(t, statePath, "outbound", "add-link", "ru-vps", "link-nl-direct",
		"--to-server", "nl-vps", "--to-inbound", "nl-awg-in", "--detour", "ru-warp", "--mtu", "1180")
	runPhase1CLI(t, statePath, "outbound", "add-link", "ru-vps", "link-nl-warp",
		"--to-server", "nl-vps", "--to-inbound", "nl-awg-in", "--detour", "ru-warp", "--mtu", "1180")

	runPhase1CLI(t, statePath, "route", "add", "ru-vps", "r-ru-warp",
		"--inbound", "ru-awg-in", "--profile", "warp", "--outbound", "ru-warp")
	runPhase1CLI(t, statePath, "route", "add", "ru-vps", "r-nl-direct",
		"--inbound", "ru-awg-in", "--profile", "nl-direct", "--outbound", "link-nl-direct")
	runPhase1CLI(t, statePath, "route", "add", "ru-vps", "r-nl-warp",
		"--inbound", "ru-awg-in", "--profile", "nl-warp", "--outbound", "link-nl-warp")
	runPhase1CLI(t, statePath, "route", "add", "nl-vps", "nl-r-direct",
		"--inbound", "nl-awg-in", "--source-cidr", "10.20.0.2/32", "--outbound", "direct")
	runPhase1CLI(t, statePath, "route", "add", "nl-vps", "nl-r-warp",
		"--inbound", "nl-awg-in", "--source-cidr", "10.20.0.3/32", "--outbound", "nl-warp")

	runPhase1CLI(t, statePath, "client", "add", "alice", "--server", "ru-vps", "--inbound", "ru-awg-in", "--profile", "warp")
	runPhase1CLI(t, statePath, "client", "add", "alice", "--server", "ru-vps", "--inbound", "ru-awg-in", "--profile", "nl-direct")
	runPhase1CLI(t, statePath, "client", "add", "alice", "--server", "ru-vps", "--inbound", "ru-awg-in", "--profile", "nl-warp")

	valOut := runPhase1CLI(t, statePath, "validate")
	if !strings.Contains(valOut, "OK:") {
		t.Fatalf("expected valid state: %s", valOut)
	}

	rendered := runPhase1CLI(t, statePath, "proxy", "render", "ru-vps")
	if !strings.Contains(rendered, `"<redacted>"`) {
		t.Fatalf("stdout render must redact secrets:\n%s", rendered)
	}
	if strings.Contains(rendered, `"wireguard"`) {
		t.Fatalf("rendered JSON must never use type wireguard:\n%s", rendered)
	}

	outDir := filepath.Join(dir, "out")
	runPhase1CLI(t, statePath, "client", "export", "--user", "alice", "--out-dir", outDir, "--qr")
	confRaw, err := os.ReadFile(filepath.Join(outDir, "alice-nl-warp.conf"))
	if err != nil {
		t.Fatalf("read exported conf: %v", err)
	}
	if !strings.Contains(string(confRaw), "MTU = 1140") || !strings.Contains(string(confRaw), "RandomTrailers = on") {
		t.Fatalf("unexpected exported client conf:\n%s", string(confRaw))
	}
	if _, err := os.Stat(filepath.Join(outDir, "alice-nl-warp.png")); err != nil {
		t.Fatalf("expected QR PNG: %v", err)
	}

	runPhase1CLI(t, statePath, "client", "revoke", "alice-warp")
	ruAfter := runPhase1CLI(t, statePath, "proxy", "render", "ru-vps")
	if strings.Contains(ruAfter, "10.10.0.2/32") {
		t.Fatal("revoked client IP 10.10.0.2/32 still present after revoke")
	}

	// Verify proxy render --out writes 0600 file with unredacted config.
	renderOut := filepath.Join(dir, "ru-vps.json")
	runPhase1CLI(t, statePath, "proxy", "render", "ru-vps", "--out", renderOut)
	info, err := os.Stat(renderOut)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on rendered --out file, err=%v info=%v", err, info)
	}

	// Verify outbound add-link without --mtu honors Defaults.LinkMTU.
	loaded, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	loaded.Defaults.LinkMTU = 1172
	if err := state.Save(statePath, loaded, nil); err != nil {
		t.Fatal(err)
	}
	runPhase1CLI(t, statePath, "outbound", "add-link", "ru-vps", "link-default-mtu",
		"--to-server", "nl-vps", "--to-inbound", "nl-awg-in", "--detour", "ru-warp")
	loaded, err = state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	ruSrv, _ := loaded.FindServer("ru-vps")
	ob, _ := ruSrv.FindOutbound("link-default-mtu")
	if ob == nil || ob.MTU != 1172 {
		t.Fatalf("expected outbound add-link to honor Defaults.LinkMTU=1172, got %+v", ob)
	}
}
