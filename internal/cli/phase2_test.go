package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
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
	runPhase1CLI(t, statePath, "client", "export", "--user", "alice", "--out-dir", outDir)
	confRaw, err := os.ReadFile(filepath.Join(outDir, "alice-nl-warp.conf"))
	if err != nil {
		t.Fatalf("read exported conf: %v", err)
	}
	// Verify exported client MTU matches inferred AWG-aware cascade MTU (< 1120 for 2-hop link + AWG31 S4/CPA).
	loadedAfterAdd, err := state.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	clNLWarp, _ := loadedAfterAdd.FindClient("alice-nl-warp")
	if clNLWarp == nil || clNLWarp.MTU < validator.MinSupportedMTU || clNLWarp.MTU >= 1120 {
		t.Fatalf("expected AWG-aware cascade MTU in [%d, 1120), got %+v", validator.MinSupportedMTU, clNLWarp)
	}
	wantMTULine := fmt.Sprintf("MTU = %d", clNLWarp.MTU)
	if !strings.Contains(string(confRaw), wantMTULine) || !strings.Contains(string(confRaw), "RandomTrailers = on") {
		t.Fatalf("unexpected exported client conf (want %s):\n%s", wantMTULine, string(confRaw))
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

func TestInferClientMTUMultiHopAndAWGOverhead(t *testing.T) {
	net := state.NewNetwork("mtu-test", state.EngineTypeUSingBox)
	net.Servers = []state.Server{
		{
			ID: "ru-vps",
			Inbounds: []state.Inbound{
				{
					ID:              "in-plain",
					ObfuscationMode: state.ObfuscationPlain,
					MTU:             1280,
				},
				{
					ID:              "in-awg31",
					ObfuscationMode: state.ObfuscationAWG31,
					MTU:             1280,
					AWG: &state.AWGServerConfig{
						S4: 24,
						ClientDefaults: &state.AWGClientDefaults{
							ContentPaddingAddition: "0-32",
						},
					},
				},
			},
			Outbounds: []state.Outbound{
				{
					ID:   "ru-warp",
					Kind: state.OutboundKindWARP,
					MTU:  1280,
				},
				{
					ID:              "amnezia-premium",
					Kind:            state.OutboundKindCustom,
					ObfuscationMode: state.ObfuscationAWG31,
					Detour:          "ru-warp",
					MTU:             1180,
					AWGServer: &state.AWGServerConfig{
						S4: 12,
					},
					AWGClient: &state.AWGClientConfig{
						ContentPaddingAddition: "0-32",
					},
				},
				{
					ID:              "link-exit",
					Kind:            state.OutboundKindServerLink,
					Detour:          "amnezia-premium",
					MTU:             1080,
					TargetServerID:  "exit-vps",
					TargetInboundID: "exit-in",
				},
			},
			Routes: []state.Route{
				{ID: "r-plain-warp", InboundID: "in-plain", MatchProfiles: []string{"warp"}, TargetOutbound: "ru-warp"},
				{ID: "r-awg-warp", InboundID: "in-awg31", MatchProfiles: []string{"warp"}, TargetOutbound: "ru-warp"},
				{ID: "r-awg-2hop", InboundID: "in-awg31", MatchProfiles: []string{"amnezia"}, TargetOutbound: "amnezia-premium"},
				{ID: "r-awg-3hop", InboundID: "in-awg31", MatchProfiles: []string{"triple"}, TargetOutbound: "link-exit"},
			},
		},
		{
			ID: "exit-vps",
			Inbounds: []state.Inbound{
				{
					ID:              "exit-in",
					ObfuscationMode: state.ObfuscationAWG31,
					MTU:             1080,
					AWG: &state.AWGServerConfig{
						S4: 16,
					},
				},
			},
		},
	}

	// 1. 1-hop plain inbound -> ru-warp (1280): 1280 - 60 = 1220
	if got := inferClientMTU(net, "ru-vps", "in-plain", "warp"); got != 1220 {
		t.Fatalf("1-hop plain -> warp: got %d, want 1220", got)
	}

	// 2. 1-hop AWG31 inbound (S4=24, CPA=0-32) -> ru-warp (1280): 1280 - (60 + 24 + 32) = 1164
	if got := inferClientMTU(net, "ru-vps", "in-awg31", "warp"); got != 1164 {
		t.Fatalf("1-hop awg31 -> warp: got %d, want 1164", got)
	}

	// 3. 2-hop AWG31 inbound -> amnezia-premium (1180, S4=12, CPA=0-32) -> ru-warp (1280):
	//    amnezia effective = min(1180, 1280 - (60+12+32)=1176) = 1176
	//    client = 1176 - (60+24+32) = 1060
	if got := inferClientMTU(net, "ru-vps", "in-awg31", "amnezia"); got != 1060 {
		t.Fatalf("2-hop awg31 -> amnezia -> warp: got %d, want 1060", got)
	}

	// 4. 3-hop AWG31 inbound -> link-exit (1080, target S4=16) -> amnezia (1176) -> ru-warp (1280):
	//    link-exit effective = min(1080, 1176 - (60+16)=1100) = 1080
	//    client = 1080 - (60+24+32) = 964
	if got := inferClientMTU(net, "ru-vps", "in-awg31", "triple"); got != 964 {
		t.Fatalf("3-hop awg31 -> link-exit -> amnezia -> warp: got %d, want 964", got)
	}
}

func TestCLIDualStackIPv6EndToEnd(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "network.json")

	net := state.NewNetwork("ds-net", state.EngineTypeUSingBox)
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

	runPhase1CLI(t, statePath, "inbound", "add", "ru-vps", "ru-in",
		"--port", "51820", "--subnet", "10.10.0.0/24", "--subnet-v6", "fd00:10:10::/64", "--mode", "awg31")
	runPhase1CLI(t, statePath, "inbound", "add", "nl-vps", "nl-in",
		"--port", "51820", "--subnet", "10.20.0.0/24", "--subnet-v6", "fd00:10:20::/64", "--mode", "plain", "--mtu", "1180")
	runPhase1CLI(t, statePath, "outbound", "add-link", "ru-vps", "link-nl",
		"--to-server", "nl-vps", "--to-inbound", "nl-in", "--mtu", "1180")
	runPhase1CLI(t, statePath, "route", "add", "ru-vps", "r-nl",
		"--inbound", "ru-in", "--profile", "nl", "--outbound", "link-nl")
	runPhase1CLI(t, statePath, "client", "add", "alice",
		"--server", "ru-vps", "--inbound", "ru-in", "--profile", "nl")

	valOut := runPhase1CLI(t, statePath, "validate")
	if !strings.Contains(valOut, "OK:") {
		t.Fatalf("expected valid dual-stack state: %s", valOut)
	}

	ruRendered := runPhase1CLI(t, statePath, "proxy", "render", "ru-vps")
	if !strings.Contains(ruRendered, "fd00:10:10::1/64") || !strings.Contains(ruRendered, "fd00:10:10::2/128") || !strings.Contains(ruRendered, "fd00:10:20::2/128") {
		t.Fatalf("expected dual-stack IPv6 addresses in ru-vps render:\n%s", ruRendered)
	}

	nlRendered := runPhase1CLI(t, statePath, "proxy", "render", "nl-vps")
	if !strings.Contains(nlRendered, "fd00:10:20::1/64") || !strings.Contains(nlRendered, "fd00:10:20::2/128") {
		t.Fatalf("expected dual-stack IPv6 addresses in nl-vps render:\n%s", nlRendered)
	}

	outDir := filepath.Join(dir, "out")
	runPhase1CLI(t, statePath, "client", "export", "alice-nl", "--out-dir", outDir)
	confRaw, err := os.ReadFile(filepath.Join(outDir, "alice-nl.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(confRaw), "Address = 10.10.0.2/32, fd00:10:10::2/128") {
		t.Fatalf("expected dual-stack Address in exported client conf:\n%s", string(confRaw))
	}
}
