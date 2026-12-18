package usingbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/compiler"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

func fp(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func fixedKeyPair(t *testing.T, fill byte) (string, string) {
	t.Helper()
	var priv [32]byte
	for i := range priv {
		priv[i] = fill
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	privB64 := base64.StdEncoding.EncodeToString(priv[:])
	pubB64, err := crypto.PublicKeyFromPrivate(privB64)
	if err != nil {
		t.Fatalf("PublicKeyFromPrivate: %v", err)
	}
	return privB64, pubB64
}

func buildAcceptanceNetwork(t *testing.T) *state.Network {
	t.Helper()
	ruInPriv, ruInPub := fixedKeyPair(t, 0x01)
	ruWarpPriv, ruWarpPub := fixedKeyPair(t, 0x02)
	linkDirectPriv, linkDirectPub := fixedKeyPair(t, 0x03)
	linkWarpPriv, linkWarpPub := fixedKeyPair(t, 0x04)
	nlInPriv, nlInPub := fixedKeyPair(t, 0x05)
	nlWarpPriv, nlWarpPub := fixedKeyPair(t, 0x06)
	c1Priv, c1Pub := fixedKeyPair(t, 0x07)
	c2Priv, c2Pub := fixedKeyPair(t, 0x08)
	c3Priv, c3Pub := fixedKeyPair(t, 0x09)
	cRevPriv, cRevPub := fixedKeyPair(t, 0x0a)
	_, warpPeerPub := fixedKeyPair(t, 0x0b)
	hpk := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x04}, 32))

	net := state.NewNetwork("acceptance", state.EngineTypeUSingBox)
	net.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Role: "entry",
			Host: "198.51.100.10",
			SSH: state.SSHConfig{
				Port:               22,
				User:               "ubuntu",
				KeyPath:            "~/.ssh/id_ed25519",
				HostKeyFingerprint: fp("ru-vps"),
			},
			Inbounds: []state.Inbound{
				{
					ID:              "ru-awg-in",
					ObfuscationMode: state.ObfuscationAWG31,
					ListenPort:      51820,
					Subnet:          "10.10.0.0/24",
					Address:         "10.10.0.1/24",
					MTU:             1280,
					PrivateKey:      ruInPriv,
					PublicKey:       ruInPub,
					AWG: &state.AWGServerConfig{
						S1:                  24,
						S2:                  24,
						S3:                  24,
						S4:                  24,
						H1:                  "1",
						H2:                  "2",
						H3:                  "3",
						H4:                  "4",
						HeaderProtectionKey: hpk,
						RandomTrailers:      true,
						DisableCookies:      true,
						ClientDefaults: &state.AWGClientDefaults{
							Jc:                     4,
							Jmin:                   40,
							Jmax:                   70,
							I1:                     awg.DefaultQUICCPS,
							ContentPaddingAddition: "0-32",
						},
					},
				},
			},
			// Intentionally declare outbounds out of topological order to verify deterministic topo-sort.
			Outbounds: []state.Outbound{
				{
					ID:                  "link-nl-warp",
					Kind:                state.OutboundKindServerLink,
					ObfuscationMode:     state.ObfuscationPlain,
					Detour:              "ru-warp",
					MTU:                 1180,
					TargetServerID:      "nl-vps",
					TargetInboundID:     "nl-awg-in",
					PrivateKey:          linkWarpPriv,
					PublicKey:           linkWarpPub,
					Address:             []string{"10.20.0.3/32"},
					PersistentKeepalive: "25",
				},
				{
					ID:                  "link-nl-direct",
					Kind:                state.OutboundKindServerLink,
					ObfuscationMode:     state.ObfuscationPlain,
					Detour:              "ru-warp",
					MTU:                 1180,
					TargetServerID:      "nl-vps",
					TargetInboundID:     "nl-awg-in",
					PrivateKey:          linkDirectPriv,
					PublicKey:           linkDirectPub,
					Address:             []string{"10.20.0.2/32"},
					PersistentKeepalive: "25",
				},
				{
					ID:              "ru-warp",
					Kind:            state.OutboundKindWARP,
					ObfuscationMode: state.ObfuscationClientOnly,
					MTU:             1280,
					PrivateKey:      ruWarpPriv,
					PublicKey:       ruWarpPub,
					Address:         []string{"172.16.0.2/32"},
					Peer: &state.OutboundPeer{
						Address:             "162.159.192.5",
						Port:                2408,
						PublicKey:           warpPeerPub,
						AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
						PersistentKeepalive: "25",
						Reserved:            []uint8{225, 243, 217},
					},
					AWGClient: awg.ClientOnlyObfuscationPreset(),
					WARPMeta:  &state.WARPMeta{AccountID: "warp-ru", ClientID: "4fPZ"},
				},
			},
			Routes: []state.Route{
				{ID: "r-ru-warp", InboundID: "ru-awg-in", MatchProfiles: []string{"warp"}, TargetOutbound: "ru-warp"},
				{ID: "r-nl-direct", InboundID: "ru-awg-in", MatchProfiles: []string{"nl-direct"}, TargetOutbound: "link-nl-direct"},
				{ID: "r-nl-warp", InboundID: "ru-awg-in", MatchProfiles: []string{"nl-warp"}, TargetOutbound: "link-nl-warp"},
				{ID: "r-empty-profile", InboundID: "ru-awg-in", MatchProfiles: []string{"unused"}, TargetOutbound: "ru-warp"},
			},
		},
		{
			ID:   "nl-vps",
			Role: "exit",
			Host: "203.0.113.20",
			SSH: state.SSHConfig{
				Port:               22,
				User:               "ubuntu",
				KeyPath:            "~/.ssh/id_ed25519",
				HostKeyFingerprint: fp("nl-vps"),
			},
			Inbounds: []state.Inbound{
				{
					ID:              "nl-awg-in",
					ObfuscationMode: state.ObfuscationPlain,
					ListenPort:      51820,
					Subnet:          "10.20.0.0/24",
					Address:         "10.20.0.1/24",
					MTU:             1180,
					PrivateKey:      nlInPriv,
					PublicKey:       nlInPub,
				},
			},
			Outbounds: []state.Outbound{
				{
					ID:              "nl-warp",
					Kind:            state.OutboundKindWARP,
					ObfuscationMode: state.ObfuscationPlain,
					MTU:             1280,
					PrivateKey:      nlWarpPriv,
					PublicKey:       nlWarpPub,
					Address:         []string{"172.16.0.2/32", "2606:4700:110:8f03:9f49:7391:77c1:1e01/128"},
					Peer: &state.OutboundPeer{
						Address:             "162.159.192.5",
						Port:                2408,
						PublicKey:           warpPeerPub,
						AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
						PersistentKeepalive: "25",
						Reserved:            []uint8{225, 243, 217},
					},
					WARPMeta: &state.WARPMeta{AccountID: "warp-nl", ClientID: "4fPZ"},
				},
			},
			Routes: []state.Route{
				{ID: "nl-r-direct", InboundID: "nl-awg-in", SourceIPCIDRs: []string{"10.20.0.2/32"}, TargetOutbound: "direct"},
				{ID: "nl-r-warp", InboundID: "nl-awg-in", SourceIPCIDRs: []string{"10.20.0.3/32"}, TargetOutbound: "nl-warp"},
			},
		},
	}
	net.Clients = []state.Client{
		{ID: "alice-warp", User: "alice", Profile: "warp", ServerID: "ru-vps", InboundID: "ru-awg-in", Address: "10.10.0.2/32", MTU: 1220, PrivateKey: c1Priv, PublicKey: c1Pub},
		{ID: "alice-nl-direct", User: "alice", Profile: "nl-direct", ServerID: "ru-vps", InboundID: "ru-awg-in", Address: "10.10.0.3/32", MTU: 1140, PrivateKey: c2Priv, PublicKey: c2Pub},
		{ID: "alice-nl-warp", User: "alice", Profile: "nl-warp", ServerID: "ru-vps", InboundID: "ru-awg-in", Address: "10.10.0.4/32", MTU: 1140, PrivateKey: c3Priv, PublicKey: c3Pub},
		{ID: "bob-revoked", User: "bob", Profile: "warp", ServerID: "ru-vps", InboundID: "ru-awg-in", Address: "10.10.0.5/32", MTU: 1220, PrivateKey: cRevPriv, PublicKey: cRevPub, Revoked: true},
	}
	return net
}

func TestCompileAcceptanceCaseDeterministicAndAWGOnly(t *testing.T) {
	net := buildAcceptanceNetwork(t)
	comp := New()

	ruJSON1, err := comp.CompileServer(net, "ru-vps")
	if err != nil {
		t.Fatalf("CompileServer(ru-vps): %v", err)
	}
	ruJSON2, err := comp.CompileServer(net, "ru-vps")
	if err != nil {
		t.Fatalf("CompileServer(ru-vps) 2nd run: %v", err)
	}
	if !bytes.Equal(ruJSON1, ruJSON2) {
		t.Fatal("RU-VPS compilation is not byte-for-byte deterministic")
	}

	nlJSON, err := comp.CompileServer(net, "nl-vps")
	if err != nil {
		t.Fatalf("CompileServer(nl-vps): %v", err)
	}

	for name, raw := range map[string][]byte{"ru-vps": ruJSON1, "nl-vps": nlJSON} {
		// Hard invariant: NEVER use "type": "wireguard" anywhere.
		if strings.Contains(string(raw), `"wireguard"`) {
			t.Fatalf("%s config must NEVER contain type \"wireguard\":\n%s", name, string(raw))
		}
		if strings.Contains(string(raw), `"useIntegratedTun"`) {
			t.Fatalf("%s config must not contain legacy amnezia-box field useIntegratedTun", name)
		}
	}

	// Verify RU-VPS topological ordering (ru-warp before link-nl-direct and link-nl-warp),
	// revoked client exclusion (10.10.0.5/32 absent), and empty profile route skipped.
	var ruDoc struct {
		Endpoints []struct {
			Type   string `json:"type"`
			Tag    string `json:"tag"`
			Detour string `json:"detour"`
			Peers  []struct {
				AllowedIPs []string `json:"allowed_ips"`
			} `json:"peers"`
		} `json:"endpoints"`
		Route struct {
			Rules []struct {
				SourceIPCIDR []string `json:"source_ip_cidr"`
				Action       string   `json:"action"`
				Outbound     string   `json:"outbound"`
			} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(ruJSON1, &ruDoc); err != nil {
		t.Fatalf("unmarshal ruJSON: %v", err)
	}

	wantOrder := []string{"ru-awg-in", "ru-warp", "link-nl-direct", "link-nl-warp"}
	if len(ruDoc.Endpoints) != len(wantOrder) {
		t.Fatalf("got %d endpoints, want %d", len(ruDoc.Endpoints), len(wantOrder))
	}
	for i, w := range wantOrder {
		if ruDoc.Endpoints[i].Tag != w {
			t.Fatalf("endpoint[%d] = %q, want %q", i, ruDoc.Endpoints[i].Tag, w)
		}
		if ruDoc.Endpoints[i].Type != "awg" {
			t.Fatalf("endpoint[%d] type = %q, want awg", i, ruDoc.Endpoints[i].Type)
		}
	}
	// Revoked client 10.10.0.5/32 must not appear in ru-awg-in peers.
	if strings.Contains(string(ruJSON1), "10.10.0.5/32") {
		t.Fatal("revoked client IP 10.10.0.5/32 leaked into RU-VPS config")
	}
	// 3 active profile rules + 1 catch-all reject rule (empty "unused" profile skipped!).
	if len(ruDoc.Route.Rules) != 4 {
		t.Fatalf("got %d route rules, want 4 (3 active + 1 catch-all reject)", len(ruDoc.Route.Rules))
	}
	if ruDoc.Route.Rules[3].Action != "reject" {
		t.Fatalf("last rule must be catch-all reject, got %+v", ruDoc.Route.Rules[3])
	}

	// Verify NL-VPS auto-synced both incoming server_link peers (10.20.0.2/32 and 10.20.0.3/32).
	if !strings.Contains(string(nlJSON), "10.20.0.2/32") || !strings.Contains(string(nlJSON), "10.20.0.3/32") {
		t.Fatalf("NL-VPS config missing auto-synced server_link peers:\n%s", string(nlJSON))
	}

	// Verify secret redaction masks private_key and header_protection_key.
	redacted, err := compiler.RedactConfigJSON(ruJSON1)
	if err != nil {
		t.Fatalf("RedactConfigJSON: %v", err)
	}
	if strings.Contains(string(redacted), net.Servers[0].Inbounds[0].PrivateKey) {
		t.Fatal("redacted JSON still contains inbound private_key")
	}
	if strings.Contains(string(redacted), net.Servers[0].Inbounds[0].AWG.HeaderProtectionKey) {
		t.Fatal("redacted JSON still contains header_protection_key")
	}

	// Live engine verification with u-sing-box check if binary is available.
	bin := os.Getenv("UVPNET_USINGBOX_BIN")
	if bin == "" {
		if _, err := os.Stat("/tmp/spike/u-sing-box-awg/bin/u-sing-box"); err == nil {
			bin = "/tmp/spike/u-sing-box-awg/bin/u-sing-box"
		}
	}
	if bin != "" {
		tmpDir := t.TempDir()
		for name, raw := range map[string][]byte{"ru-vps.json": ruJSON1, "nl-vps.json": nlJSON} {
			cfgPath := filepath.Join(tmpDir, name)
			if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			cmd := exec.Command(bin, "check", "-c", cfgPath)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("u-sing-box check failed for %s: %v\noutput:\n%s\nconfig:\n%s", name, err, string(out), string(raw))
			}
		}
	}
}

func TestValidateCapabilitiesScopesToServerAndRejectsUnknown(t *testing.T) {
	net := buildAcceptanceNetwork(t)
	comp := New()

	// Unknown server must return an error issue.
	missingIssues := comp.ValidateCapabilities(net, "no-such-server")
	if len(missingIssues) == 0 || !strings.Contains(missingIssues[0].Message, "not found") {
		t.Fatalf("expected unknown server issue, got: %+v", missingIssues)
	}

	// Inject an error ONLY on nl-vps; ru-vps ValidateCapabilities must not fail because of nl-vps.
	net.Servers[1].Inbounds[0].ListenPort = 0
	ruIssues := comp.ValidateCapabilities(net, "ru-vps")
	for _, iss := range ruIssues {
		if strings.Contains(iss.Path, "nl-vps") {
			t.Fatalf("ValidateCapabilities(ru-vps) leaked nl-vps issue: %+v", iss)
		}
	}
	nlIssues := comp.ValidateCapabilities(net, "nl-vps")
	if len(nlIssues) == 0 {
		t.Fatal("expected ValidateCapabilities(nl-vps) to report nl-vps listen_port error")
	}
}

func TestDetouredDomainEndpointUsesDNSWarp(t *testing.T) {
	net := buildAcceptanceNetwork(t)
	// Change nl-vps host to a domain name so link-nl-direct (which detours via ru-warp) needs domain_resolver.
	net.Servers[1].Host = "nl.example.test"
	comp := New()

	raw, err := comp.CompileServer(net, "ru-vps")
	if err != nil {
		t.Fatalf("CompileServer(ru-vps): %v", err)
	}
	var doc struct {
		DNS struct {
			Servers []struct {
				Tag    string `json:"tag"`
				Detour string `json:"detour"`
			} `json:"servers"`
		} `json:"dns"`
		Endpoints []struct {
			Tag            string `json:"tag"`
			DomainResolver string `json:"domain_resolver"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	foundWarpDNS := false
	for _, s := range doc.DNS.Servers {
		if s.Tag == "dns-warp" && s.Detour == "ru-warp" {
			foundWarpDNS = true
		}
	}
	if !foundWarpDNS {
		t.Fatalf("expected dns-warp server with detour=ru-warp, got: %+v", doc.DNS.Servers)
	}
	for _, ep := range doc.Endpoints {
		if ep.Tag == "link-nl-direct" && ep.DomainResolver != "dns-warp" {
			t.Fatalf("expected link-nl-direct domain_resolver=dns-warp, got %q", ep.DomainResolver)
		}
	}
}

func TestKeepaliveRangeAndLegacyJSONCompatibility(t *testing.T) {
	// 1. Legacy network.json with numeric persistent_keepalive must unmarshal cleanly.
	legacyJSON := `{"persistent_keepalive": 25}`
	var ob state.Outbound
	if err := json.Unmarshal([]byte(legacyJSON), &ob); err != nil {
		t.Fatalf("unmarshal legacy numeric persistent_keepalive: %v", err)
	}
	if ob.PersistentKeepalive != "25" {
		t.Fatalf("expected \"25\", got %q", ob.PersistentKeepalive)
	}

	// Range string must also unmarshal cleanly.
	rangeJSON := `{"persistent_keepalive": "25-35"}`
	var obRange state.Outbound
	if err := json.Unmarshal([]byte(rangeJSON), &obRange); err != nil {
		t.Fatalf("unmarshal range persistent_keepalive: %v", err)
	}
	if obRange.PersistentKeepalive != "25-35" {
		t.Fatalf("expected \"25-35\", got %q", obRange.PersistentKeepalive)
	}

	for _, tc := range []struct {
		raw  string
		want state.Uint16Range
	}{
		{`{"persistent_keepalive": 0}`, ""},
		{`{"persistent_keepalive": "0"}`, ""},
		{`{"persistent_keepalive": "0-0"}`, ""},
		{`{"persistent_keepalive": "0 - 0"}`, ""},
		{`{"persistent_keepalive": "25 - 35"}`, "25-35"},
	} {
		var tmp state.Outbound
		if err := json.Unmarshal([]byte(tc.raw), &tmp); err != nil {
			t.Fatalf("unmarshal %s: %v", tc.raw, err)
		}
		if tmp.PersistentKeepalive != tc.want {
			t.Fatalf("unmarshal %s: got %q, want %q", tc.raw, tmp.PersistentKeepalive, tc.want)
		}
	}

	// 2. Compiler emits single value as JSON number and range as JSON string (matching u-sing-box AWGUint16Range).
	net := buildAcceptanceNetwork(t)
	net.Servers[0].Outbounds[2].Peer.PersistentKeepalive = "25-35" // ru-warp
	// link-nl-direct remains "25"

	comp := New()
	raw, err := comp.CompileServer(net, "ru-vps")
	if err != nil {
		t.Fatalf("CompileServer: %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, `"persistent_keepalive_interval": "25-35"`) {
		t.Fatalf("expected string range persistent_keepalive_interval in compiled JSON:\n%s", s)
	}
	if !strings.Contains(s, `"persistent_keepalive_interval": 25`) {
		t.Fatalf("expected numeric single persistent_keepalive_interval in compiled JSON:\n%s", s)
	}
}

func TestCompileDualStackIPv6(t *testing.T) {
	net := buildAcceptanceNetwork(t)
	net.Servers[0].Inbounds[0].SubnetV6 = "fd00:10:10::/64"
	net.Servers[0].Inbounds[0].AddressV6 = "fd00:10:10::1/64"
	net.Servers[1].Inbounds[0].SubnetV6 = "fd00:10:20::/64"
	net.Servers[1].Inbounds[0].AddressV6 = "fd00:10:20::1/64"

	// Outbounds[0] is link-nl-warp, Outbounds[1] is link-nl-direct
	net.Servers[0].Outbounds[0].Address = append(net.Servers[0].Outbounds[0].Address, "fd00:10:20::3/128")
	net.Servers[0].Outbounds[1].Address = append(net.Servers[0].Outbounds[1].Address, "fd00:10:20::2/128")

	net.Clients[0].AddressV6 = "fd00:10:10::2/128"
	net.Clients[1].AddressV6 = "fd00:10:10::3/128"
	net.Clients[2].AddressV6 = "fd00:10:10::4/128"

	comp := New()
	ruRaw, err := comp.CompileServer(net, "ru-vps")
	if err != nil {
		t.Fatalf("CompileServer(ru-vps): %v", err)
	}
	nlRaw, err := comp.CompileServer(net, "nl-vps")
	if err != nil {
		t.Fatalf("CompileServer(nl-vps): %v", err)
	}

	var ruDoc struct {
		Endpoints []struct {
			Tag     string   `json:"tag"`
			Address []string `json:"address"`
			Peers   []struct {
				AllowedIPs []string `json:"allowed_ips"`
			} `json:"peers"`
		} `json:"endpoints"`
		Route struct {
			Rules []struct {
				SourceIPCIDR []string `json:"source_ip_cidr"`
				Outbound     string   `json:"outbound"`
			} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(ruRaw, &ruDoc); err != nil {
		t.Fatalf("unmarshal ru: %v", err)
	}
	// ru-awg-in address must include IPv6
	if len(ruDoc.Endpoints[0].Address) != 2 || ruDoc.Endpoints[0].Address[1] != "fd00:10:10::1/64" {
		t.Fatalf("expected dual-stack ru-awg-in address, got %v", ruDoc.Endpoints[0].Address)
	}
	// client peer allowed_ips must include both IPv4 and IPv6
	var foundAliceWarpPeer bool
	for _, p := range ruDoc.Endpoints[0].Peers {
		if len(p.AllowedIPs) > 0 && p.AllowedIPs[0] == "10.10.0.2/32" {
			foundAliceWarpPeer = true
			if len(p.AllowedIPs) != 2 || p.AllowedIPs[1] != "fd00:10:10::2/128" {
				t.Fatalf("expected dual-stack client allowed_ips for alice-warp, got %v", p.AllowedIPs)
			}
		}
	}
	if !foundAliceWarpPeer {
		t.Fatalf("alice-warp peer 10.10.0.2/32 not found in %+v", ruDoc.Endpoints[0].Peers)
	}
	// route rule source_ip_cidr must include both IPv4 and IPv6 client CIDRs
	if len(ruDoc.Route.Rules[0].SourceIPCIDR) != 2 || ruDoc.Route.Rules[0].SourceIPCIDR[1] != "fd00:10:10::2/128" {
		t.Fatalf("expected dual-stack source_ip_cidr on route rule, got %v", ruDoc.Route.Rules[0].SourceIPCIDR)
	}

	// nl-awg-in incoming server_link peers must include both IPv4 and IPv6 addresses!
	if !strings.Contains(string(nlRaw), `"fd00:10:20::1/64"`) ||
		!strings.Contains(string(nlRaw), `"fd00:10:20::2/128"`) ||
		!strings.Contains(string(nlRaw), `"fd00:10:20::3/128"`) {
		t.Fatalf("expected dual-stack IPv6 addresses in nl-vps config:\n%s", string(nlRaw))
	}
}
