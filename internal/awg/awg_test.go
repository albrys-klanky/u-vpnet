package awg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

func TestPresetsSatisfyValidator(t *testing.T) {
	for _, name := range []string{PresetRFStrict, PresetRFBalanced} {
		cfg, err := GenerateServerPreset(name)
		if err != nil {
			t.Fatalf("GenerateServerPreset(%q): %v", name, err)
		}
		if cfg.S1 < 12 || cfg.S1 != cfg.S2 || cfg.S2 != cfg.S3 || cfg.S3 != cfg.S4 {
			t.Fatalf("preset %q must have equal S1..S4 >= 12, got %d/%d/%d/%d", name, cfg.S1, cfg.S2, cfg.S3, cfg.S4)
		}
		if cfg.ClientDefaults == nil || strings.Contains(cfg.ClientDefaults.I1, "<c>") {
			t.Fatalf("preset %q must not contain unsupported <c> CPS tag", name)
		}
		if err := validator.ValidateCPSSignature(cfg.ClientDefaults.I1); err != nil {
			t.Fatalf("preset %q invalid CPS I1: %v", name, err)
		}
	}

	co := ClientOnlyObfuscationPreset()
	if err := validator.ValidateCPSSignature(co.I1); err != nil {
		t.Fatalf("client-only CPS invalid: %v", err)
	}
}

func TestParseWARPAndProtonConf(t *testing.T) {
	priv, _, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerPub, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	warpConf := `
# Cloudflare WARP config
[Interface]
PrivateKey = ` + priv + `
Address = 172.16.0.2/32, 2606:4700:110:8f03::1/128
DNS = 1.1.1.1
MTU = 1280
ClientID = 4fPZ

[Peer]
PublicKey = ` + peerPub + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 162.159.192.5:2408
PersistentKeepalive = 25
`
	parsed, err := ParseConf(warpConf)
	if err != nil {
		t.Fatalf("ParseConf WARP: %v", err)
	}
	ob, err := parsed.ToOutbound(ImportOptions{
		ID:        "ru-warp",
		Kind:      state.OutboundKindWARP,
		Obfuscate: true,
	})
	if err != nil {
		t.Fatalf("ToOutbound: %v", err)
	}
	if ob.ObfuscationMode != state.ObfuscationClientOnly {
		t.Fatalf("expected client_only mode with --obfuscate, got %q", ob.ObfuscationMode)
	}
	if ob.AWGClient == nil || ob.AWGClient.Jc == 0 || ob.AWGClient.I1 == "" {
		t.Fatalf("expected client-only AWG obfuscation params, got %+v", ob.AWGClient)
	}
	if ob.AWGServer != nil {
		t.Fatal("client_only WARP outbound must not have wire-mutating AWGServer")
	}
	if len(ob.Peer.Reserved) != 3 || ob.Peer.Reserved[0] != 225 || ob.Peer.Reserved[1] != 243 || ob.Peer.Reserved[2] != 217 {
		t.Fatalf("unexpected reserved bytes: %v", ob.Peer.Reserved)
	}
}

func TestRenderClientConf(t *testing.T) {
	srvPriv, srvPub, _ := crypto.GenerateKeyPair()
	clPriv, clPub, _ := crypto.GenerateKeyPair()
	preset, err := GenerateServerPreset(PresetRFStrict)
	if err != nil {
		t.Fatal(err)
	}

	net := state.NewNetwork("test", state.EngineTypeUSingBox)
	net.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Host: "198.51.100.10",
			Inbounds: []state.Inbound{
				{
					ID:              "ru-awg-in",
					ObfuscationMode: state.ObfuscationAWG31,
					ListenPort:      51820,
					Subnet:          "10.10.0.0/24",
					Address:         "10.10.0.1/24",
					MTU:             1280,
					PrivateKey:      srvPriv,
					PublicKey:       srvPub,
					AWG:             preset,
				},
			},
		},
	}
	net.Clients = []state.Client{
		{
			ID:         "alice-nl-warp",
			User:       "alice",
			Profile:    "nl-warp",
			ServerID:   "ru-vps",
			InboundID:  "ru-awg-in",
			Address:    "10.10.0.4/32",
			MTU:        1140,
			PrivateKey: clPriv,
			PublicKey:  clPub,
		},
	}

	conf, err := RenderClientConf(net, "alice-nl-warp")
	if err != nil {
		t.Fatalf("RenderClientConf: %v", err)
	}

	for _, mustContain := range []string{
		"[Interface]",
		"PrivateKey = " + clPriv,
		"Address = 10.10.0.4/32",
		"MTU = 1140",
		"HeaderProtectionKey = " + preset.HeaderProtectionKey,
		"RandomTrailers = on",
		"DisableCookies = on",
		"[Peer]",
		"PublicKey = " + srvPub,
		"Endpoint = 198.51.100.10:51820",
	} {
		if !strings.Contains(conf, mustContain) {
			t.Errorf("client conf missing %q:\n%s", mustContain, conf)
		}
	}
	if strings.Contains(conf, "RandomTrailers = true") || strings.Contains(conf, "DisableCookies = true") {
		t.Fatalf("client conf must use on/off for booleans, not true/false:\n%s", conf)
	}
}

func TestParseConfZeroAWGStaysPlainAndRejectsMultiPeer(t *testing.T) {
	priv, _, _ := crypto.GenerateKeyPair()
	_, peerPub, _ := crypto.GenerateKeyPair()

	zeroAWGConf := `
[Interface]
PrivateKey = ` + priv + `
Address = 10.0.0.2/32
S1 = 0
Jc = 0
RandomTrailers = off

[Peer]
PublicKey = ` + peerPub + `
Endpoint = 198.51.100.1:51820
AllowedIPs = 0.0.0.0/0
`
	parsed, err := ParseConf(zeroAWGConf)
	if err != nil {
		t.Fatalf("ParseConf zero AWG: %v", err)
	}
	ob, err := parsed.ToOutbound(ImportOptions{ID: "plain-ob", Kind: state.OutboundKindCustom})
	if err != nil {
		t.Fatalf("ToOutbound: %v", err)
	}
	if ob.ObfuscationMode != state.ObfuscationPlain || ob.AWGServer != nil || ob.AWGClient != nil {
		t.Fatalf("expected plain outbound for zero/off AWG fields, got mode=%q srv=%+v cli=%+v", ob.ObfuscationMode, ob.AWGServer, ob.AWGClient)
	}

	multiPeerConf := zeroAWGConf + `
[Peer]
PublicKey = ` + peerPub + `
Endpoint = 198.51.100.2:51820
AllowedIPs = 10.1.0.0/24
`
	if _, err := ParseConf(multiPeerConf); err == nil || !strings.Contains(err.Error(), "multiple [Peer]") {
		t.Fatalf("expected multiple [Peer] rejection, got: %v", err)
	}
}

func TestWriteSecretFile0600TightensExistingPerms(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.conf")
	if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecretFile0600(p, []byte("PrivateKey = secret\n")); err != nil {
		t.Fatalf("WriteSecretFile0600: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 after overwrite, got %o", info.Mode().Perm())
	}
}

func TestParseAmneziaPremiumConfWithLargeSAndKeepaliveRange(t *testing.T) {
	priv, _, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerPub, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	hpk, err := crypto.GenerateRandomKey32()
	if err != nil {
		t.Fatal(err)
	}

	premiumConf := `
[Interface]
PrivateKey = ` + priv + `
Address = 10.8.1.2/32
DNS = 1.1.1.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 1131
S2 = 1232
S3 = 1004
S4 = 12
H1 = 100001-200000
H2 = 300001-400000
H3 = 500001-600000
H4 = 700001-800000
I1 = <b 0xc70000000108><r 8><b 0x0000><r 16>
HeaderProtectionKey = ` + hpk + `
ContentPaddingAddition = 0-32
RandomTrailers = off
DisableCookies = on

[Peer]
PublicKey = ` + peerPub + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.77:51820
PersistentKeepalive = 25-35
`
	parsed, err := ParseConf(premiumConf)
	if err != nil {
		t.Fatalf("ParseConf Amnezia Premium: %v", err)
	}
	if parsed.PersistentKeepalive != "25-35" {
		t.Fatalf("expected PersistentKeepalive 25-35, got %q", parsed.PersistentKeepalive)
	}
	ob, err := parsed.ToOutbound(ImportOptions{
		ID:   "amnezia-premium",
		Kind: state.OutboundKindCustom,
	})
	if err != nil {
		t.Fatalf("ToOutbound: %v", err)
	}
	if ob.ObfuscationMode != state.ObfuscationAWG31 {
		t.Fatalf("expected awg31 mode, got %q", ob.ObfuscationMode)
	}
	if ob.AWGServer == nil || ob.AWGServer.S1 != 1131 || ob.AWGServer.S2 != 1232 || ob.AWGServer.S3 != 1004 || ob.AWGServer.S4 != 12 {
		t.Fatalf("unexpected AWGServer S1..S4: %+v", ob.AWGServer)
	}
	if ob.Peer.PersistentKeepalive != "25-35" {
		t.Fatalf("expected outbound peer keepalive 25-35, got %q", ob.Peer.PersistentKeepalive)
	}

	// Verify full state validation accepts this imported Amnezia Premium outbound!
	net := state.NewNetwork("amnezia-test", state.EngineTypeUSingBox)
	net.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Host: "198.51.100.10",
			SSH: state.SSHConfig{
				Port:               22,
				User:               "ubuntu",
				HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			},
			Outbounds: []state.Outbound{*ob},
		},
	}
	if res := validator.Validate(net); res.HasErrors() {
		t.Fatalf("expected Amnezia Premium outbound to pass validator, got: %v", res.Err())
	}

	// Invalid keepalive range must be rejected at parse time.
	badConf := strings.Replace(premiumConf, "PersistentKeepalive = 25-35", "PersistentKeepalive = 35-25", 1)
	if _, err := ParseConf(badConf); err == nil || !strings.Contains(err.Error(), "PersistentKeepalive") {
		t.Fatalf("expected invalid PersistentKeepalive range error, got: %v", err)
	}
}

func TestRenderClientConfDualStackAndKeepaliveRange(t *testing.T) {
	srvPriv, srvPub, _ := crypto.GenerateKeyPair()
	clPriv, clPub, _ := crypto.GenerateKeyPair()
	preset, err := GenerateServerPreset(PresetRFBalanced)
	if err != nil {
		t.Fatal(err)
	}
	preset.ClientDefaults.PersistentKeepalive = "25-35"

	net := state.NewNetwork("dualstack", state.EngineTypeUSingBox)
	net.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Host: "198.51.100.10",
			Inbounds: []state.Inbound{
				{
					ID:              "ru-awg-in",
					ObfuscationMode: state.ObfuscationAWG31,
					ListenPort:      51820,
					Subnet:          "10.10.0.0/24",
					Address:         "10.10.0.1/24",
					SubnetV6:        "fd00:10:10::/64",
					AddressV6:       "fd00:10:10::1/64",
					MTU:             1280,
					PrivateKey:      srvPriv,
					PublicKey:       srvPub,
					AWG:             preset,
				},
			},
		},
	}
	net.Clients = []state.Client{
		{
			ID:         "alice-ds",
			User:       "alice",
			Profile:    "warp",
			ServerID:   "ru-vps",
			InboundID:  "ru-awg-in",
			Address:    "10.10.0.2/32",
			AddressV6:  "fd00:10:10::2/128",
			MTU:        1140,
			PrivateKey: clPriv,
			PublicKey:  clPub,
		},
	}

	conf, err := RenderClientConf(net, "alice-ds")
	if err != nil {
		t.Fatalf("RenderClientConf: %v", err)
	}
	if !strings.Contains(conf, "Address = 10.10.0.2/32, fd00:10:10::2/128\n") {
		t.Fatalf("expected dual-stack Address line, got:\n%s", conf)
	}
	if !strings.Contains(conf, "PersistentKeepalive = 25-35\n") {
		t.Fatalf("expected PersistentKeepalive = 25-35, got:\n%s", conf)
	}
}

func TestParseConfNormalizesKeepaliveSpacingAndZeroRange(t *testing.T) {
	priv, _, _ := crypto.GenerateKeyPair()
	_, peerPub, _ := crypto.GenerateKeyPair()

	for _, tc := range []struct {
		raw  string
		want state.Uint16Range
	}{
		{"25 - 35", "25-35"},
		{" 25-35 ", "25-35"},
		{"0-0", ""},
		{"0 - 0", ""},
		{"0", ""},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			conf := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = " + peerPub + "\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = " + tc.raw + "\n"
			parsed, err := ParseConf(conf)
			if err != nil {
				t.Fatalf("ParseConf(%q): %v", tc.raw, err)
			}
			if parsed.PersistentKeepalive != tc.want {
				t.Fatalf("ParseConf(%q) PersistentKeepalive = %q, want %q", tc.raw, parsed.PersistentKeepalive, tc.want)
			}
		})
	}
}
