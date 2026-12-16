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

func TestRenderClientConfAndQR(t *testing.T) {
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

	// Verify terminal QR and PNG export (with 0600 permissions).
	qrText, err := RenderQRTerminal(conf)
	if err != nil || len(qrText) < 50 {
		t.Fatalf("RenderQRTerminal failed: err=%v len=%d", err, len(qrText))
	}
	pngPath := filepath.Join(t.TempDir(), "alice-nl-warp.png")
	if err := WriteQRPNG(conf, pngPath, 256); err != nil {
		t.Fatalf("WriteQRPNG: %v", err)
	}
	info, err := os.Stat(pngPath)
	if err != nil {
		t.Fatalf("stat QR PNG: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected QR PNG permissions 0600, got %o", info.Mode().Perm())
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
