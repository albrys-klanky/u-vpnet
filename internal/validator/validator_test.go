package validator

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

func testFingerprint(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func mustKeyPair(t *testing.T) (string, string) {
	t.Helper()
	priv, pub, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return priv, pub
}

func buildValidAcceptanceNetwork(t *testing.T) *state.Network {
	t.Helper()
	ruInPriv, ruInPub := mustKeyPair(t)
	ruWarpPriv, ruWarpPub := mustKeyPair(t)
	linkDirectPriv, linkDirectPub := mustKeyPair(t)
	linkWarpPriv, linkWarpPub := mustKeyPair(t)
	nlInPriv, nlInPub := mustKeyPair(t)
	nlWarpPriv, nlWarpPub := mustKeyPair(t)
	c1Priv, c1Pub := mustKeyPair(t)
	c2Priv, c2Pub := mustKeyPair(t)
	c3Priv, c3Pub := mustKeyPair(t)
	_, warpPeerPub := mustKeyPair(t)
	hpk, err := crypto.GenerateRandomKey32()
	if err != nil {
		t.Fatalf("GenerateRandomKey32: %v", err)
	}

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
				HostKeyFingerprint: testFingerprint("ru-vps"),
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
							I1:                     "<b 0xc70000000108><r 8><b 0x0000><r 16>",
							ContentPaddingAddition: "0-32",
							RekeyAfterTime:         "110-125",
							RekeyTimeout:           "4-6",
							RejectAfterTime:        "175-185",
							KeepaliveTimeout:       "9-12",
							MaxHandshakeAttempts:   "18-22",
						},
					},
				},
			},
			Outbounds: []state.Outbound{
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
					AWGClient: &state.AWGClientConfig{
						Jc:   4,
						Jmin: 40,
						Jmax: 70,
						I1:   "<b 0xc70000000108><r 8><b 0x0000><r 16>",
					},
					WARPMeta: &state.WARPMeta{
						AccountID: "acct-ru-1",
						ClientID:  "4fPZ",
					},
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
			},
			Routes: []state.Route{
				{ID: "r-ru-warp", InboundID: "ru-awg-in", MatchProfiles: []string{"warp"}, TargetOutbound: "ru-warp"},
				{ID: "r-nl-direct", InboundID: "ru-awg-in", MatchProfiles: []string{"nl-direct"}, TargetOutbound: "link-nl-direct"},
				{ID: "r-nl-warp", InboundID: "ru-awg-in", MatchProfiles: []string{"nl-warp"}, TargetOutbound: "link-nl-warp"},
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
				HostKeyFingerprint: testFingerprint("nl-vps"),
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
					Address:         []string{"172.16.0.2/32"},
					Peer: &state.OutboundPeer{
						Address:             "162.159.192.5",
						Port:                2408,
						PublicKey:           warpPeerPub,
						AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
						PersistentKeepalive: "25",
						Reserved:            []uint8{225, 243, 217},
					},
					WARPMeta: &state.WARPMeta{
						AccountID: "acct-nl-2",
						ClientID:  "4fPZ",
					},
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
	}
	return net
}

func TestValidateValidAcceptanceNetwork(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	res := Validate(net)
	if res.HasErrors() {
		t.Fatalf("expected valid acceptance network, got errors:\n%v", res.Err())
	}
	if len(res.Warnings()) != 0 {
		t.Fatalf("expected 0 warnings, got %v", res.Warnings())
	}
}

func TestValidateRejectsInvalidCPSTagC(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	net.Servers[0].Outbounds[0].AWGClient.I1 = "<b 0x0102><c><t>"
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), "unsupported CPS tag <c>") {
		t.Fatalf("expected unsupported <c> CPS tag error, got: %v", res.Err())
	}
}

func TestValidateRejectsHPKWithSmallS(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	net.Servers[0].Inbounds[0].AWG.S2 = 11
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), ">= 12") {
		t.Fatalf("expected S1..S4 >= 12 error, got: %v", res.Err())
	}
}

func TestValidateRejectsOverlappingH(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	net.Servers[0].Inbounds[0].AWG.H1 = "100-200"
	net.Servers[0].Inbounds[0].AWG.H2 = "150-250"
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), "overlaps") {
		t.Fatalf("expected H1/H2 overlap error, got: %v", res.Err())
	}
}

func TestValidateRejectsDuplicateWARPAccount(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	net.Servers[1].Outbounds[0].WARPMeta.AccountID = "acct-ru-1"
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), "unique WARP account") {
		t.Fatalf("expected duplicate WARP account error, got: %v", res.Err())
	}
}

func TestValidateRejectsCascadeMTUViolation(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	// link-nl-direct detours through ru-warp (MTU 1280); setting link MTU to 1280 must fail.
	net.Servers[0].Outbounds[1].MTU = 1280
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), "cascade MTU violation") {
		t.Fatalf("expected cascade MTU violation error, got: %v", res.Err())
	}
}

func TestValidateRejectsReservedWithWireMutation(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	net.Servers[0].Outbounds[0].ObfuscationMode = state.ObfuscationAWG31
	net.Servers[0].Outbounds[0].AWGServer = &state.AWGServerConfig{
		S1: 12, S2: 12, S3: 12, S4: 12,
		H1: "1", H2: "2", H3: "3", H4: "4",
	}
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), "reserved is incompatible") {
		t.Fatalf("expected reserved incompatibility error, got: %v", res.Err())
	}
}

func TestValidateRejectsDetourCycle(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	net.Servers[0].Outbounds[0].Detour = "link-nl-direct"
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), "detour cycle") {
		t.Fatalf("expected detour cycle error, got: %v", res.Err())
	}
}

func TestValidateRejectsNetworkAndBroadcastAddresses(t *testing.T) {
	t.Run("inbound network address", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Inbounds[0].Address = "10.10.0.0/24"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "network address") {
			t.Fatalf("expected network address error, got: %v", res.Err())
		}
	})
	t.Run("client broadcast address", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Clients[0].Address = "10.10.0.255/32"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "broadcast address") {
			t.Fatalf("expected broadcast address error, got: %v", res.Err())
		}
	})
	t.Run("server_link broadcast address", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Outbounds[1].Address = []string{"10.20.0.255/32"}
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "broadcast address") {
			t.Fatalf("expected server_link broadcast address error, got: %v", res.Err())
		}
	})
}

func TestValidateRejectsOverlappingInboundSubnets(t *testing.T) {
	net := buildValidAcceptanceNetwork(t)
	priv, pub := mustKeyPair(t)
	net.Servers[0].Inbounds = append(net.Servers[0].Inbounds, state.Inbound{
		ID:              "ru-awg-in-2",
		ObfuscationMode: state.ObfuscationPlain,
		ListenPort:      51821,
		Subnet:          "10.10.0.128/25",
		Address:         "10.10.0.129/25",
		MTU:             1280,
		PrivateKey:      priv,
		PublicKey:       pub,
	})
	res := Validate(net)
	if !res.HasErrors() || !strings.Contains(res.Err().Error(), "overlaps") {
		t.Fatalf("expected overlapping subnet error, got: %v", res.Err())
	}
}

func TestValidateServerLinkObfuscationRules(t *testing.T) {
	t.Run("rejects awg_server on server_link", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Outbounds[1].AWGServer = &state.AWGServerConfig{S1: 12, S2: 12, S3: 12, S4: 12}
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "must not set awg_server") {
			t.Fatalf("expected awg_server rejection on server_link, got: %v", res.Err())
		}
	})
	t.Run("rejects client_only without awg_client", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Outbounds[1].ObfuscationMode = state.ObfuscationClientOnly
		net.Servers[0].Outbounds[1].AWGClient = nil
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "requires awg_client") {
			t.Fatalf("expected client_only requires awg_client error, got: %v", res.Err())
		}
	})
	t.Run("rejects invalid obfuscation_mode", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Outbounds[1].ObfuscationMode = "bogus"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "invalid obfuscation_mode") {
			t.Fatalf("expected invalid obfuscation_mode error, got: %v", res.Err())
		}
	})
}

func TestValidateSSHProxyJumpAndInlineKey(t *testing.T) {
	t.Run("self jump", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].SSH.ProxyJump = "ru-vps"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "cannot reference the same server") {
			t.Fatalf("expected self proxy_jump error, got: %v", res.Err())
		}
	})
	t.Run("unknown target", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].SSH.ProxyJump = "ghost"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "not found") {
			t.Fatalf("expected unknown proxy_jump error, got: %v", res.Err())
		}
	})
	t.Run("cycle", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].SSH.ProxyJump = "nl-vps"
		net.Servers[1].SSH.ProxyJump = "ru-vps"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "proxy_jump cycle") {
			t.Fatalf("expected proxy_jump cycle error, got: %v", res.Err())
		}
	})
	t.Run("proxy_jump and socks5_proxy together", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[1].SSH.ProxyJump = "ru-vps"
		net.Servers[1].SSH.SOCKS5Proxy = "127.0.0.1:1080"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "cannot be set simultaneously") {
			t.Fatalf("expected mutual exclusion error, got: %v", res.Err())
		}
	})
	t.Run("inline PKCS8 private key", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].SSH.KeyPath = "-----BEGIN PRIVATE KEY-----\nMIIE..."
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "file path") {
			t.Fatalf("expected inline private key error, got: %v", res.Err())
		}
	})
}

func TestValidateAmneziaPremiumLargeS1ToS4AndBounds(t *testing.T) {
	t.Run("accepts real Amnezia Premium S1..S4 values > 1000", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Inbounds[0].AWG.S1 = 1131
		net.Servers[0].Inbounds[0].AWG.S2 = 1232
		net.Servers[0].Inbounds[0].AWG.S3 = 1004
		net.Servers[0].Inbounds[0].AWG.S4 = 12
		net.Servers[0].Inbounds[0].AWG.RandomTrailers = false
		res := Validate(net)
		if res.HasErrors() {
			t.Fatalf("expected Amnezia Premium S1=1131/S2=1232/S3=1004/S4=12 to pass, got: %v", res.Err())
		}
	})

	bounds := []struct {
		name   string
		mutate func(a *state.AWGServerConfig)
		want   string
	}{
		{"S1 exceeds MaxAWGS1", func(a *state.AWGServerConfig) { a.S1 = MaxAWGS1 + 1 }, "exceeds u-sing-box initiation packet limit"},
		{"S2 exceeds MaxAWGS2", func(a *state.AWGServerConfig) { a.S2 = MaxAWGS2 + 1 }, "exceeds u-sing-box response packet limit"},
		{"S3 exceeds MaxAWGS3", func(a *state.AWGServerConfig) { a.S3 = MaxAWGS3 + 1 }, "exceeds u-sing-box cookie reply packet limit"},
		{"S4 exceeds MaxAWGS4", func(a *state.AWGServerConfig) { a.S4 = MaxAWGS4 + 1 }, "exceeds transport packet padding limit"},
		{"negative S1", func(a *state.AWGServerConfig) { a.S1 = -1 }, "S1..S4 must be non-negative"},
	}
	for _, tc := range bounds {
		t.Run(tc.name, func(t *testing.T) {
			net := buildValidAcceptanceNetwork(t)
			net.Servers[0].Inbounds[0].AWG.RandomTrailers = false
			tc.mutate(net.Servers[0].Inbounds[0].AWG)
			res := Validate(net)
			if !res.HasErrors() || !strings.Contains(res.Err().Error(), tc.want) {
				t.Fatalf("expected %q error, got: %v", tc.want, res.Err())
			}
		})
	}
}

func TestValidatePersistentKeepaliveRange(t *testing.T) {
	t.Run("accepts range 25-35", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Outbounds[0].Peer.PersistentKeepalive = "25-35"
		net.Servers[0].Outbounds[1].PersistentKeepalive = "20-30"
		net.Servers[0].Inbounds[0].AWG.ClientDefaults.PersistentKeepalive = "25-35"
		res := Validate(net)
		if res.HasErrors() {
			t.Fatalf("expected range persistent_keepalive to pass, got: %v", res.Err())
		}
	})

	for _, bad := range []state.Uint16Range{"35-25", "70000", "abc", "(off)"} {
		t.Run("rejects "+string(bad), func(t *testing.T) {
			net := buildValidAcceptanceNetwork(t)
			net.Servers[0].Outbounds[0].Peer.PersistentKeepalive = bad
			res := Validate(net)
			if !res.HasErrors() || !strings.Contains(res.Err().Error(), "persistent_keepalive") {
				t.Fatalf("expected persistent_keepalive error for %q, got: %v", bad, res.Err())
			}
		})
	}
}

func TestValidateCascadeMTUHeadroomWarningAndLowMTU(t *testing.T) {
	t.Run("warns when detour MTU headroom is below WireGuard + AWG overhead", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		// ru-warp is 1280; set target nl-awg-in MTU to 1240 so link-nl-direct=1240 isolates the headroom warning (<60).
		net.Servers[1].Inbounds[0].MTU = 1240
		net.Servers[0].Outbounds[1].MTU = 1240
		res := Validate(net)
		if res.HasErrors() {
			t.Fatalf("expected warning only, got errors: %v", res.Err())
		}
		if len(res.Warnings()) == 0 || !strings.Contains(res.Warnings()[0].Message, "recommended >= 60 bytes for WireGuard/AWG overhead") {
			t.Fatalf("expected MTU headroom warning, got: %+v", res.Warnings())
		}
	})

	t.Run("accepts deep-chain MTU down to 576 and rejects 575", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Clients[2].MTU = 576
		if res := Validate(net); res.HasErrors() {
			t.Fatalf("expected MTU 576 to be accepted, got: %v", res.Err())
		}
		net.Clients[2].MTU = 575
		if res := Validate(net); !res.HasErrors() {
			t.Fatal("expected MTU 575 to be rejected")
		}
	})
}

func TestValidateDualStackIPv6(t *testing.T) {
	t.Run("accepts valid dual-stack inbound, server_link, and client", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Inbounds[0].SubnetV6 = "fd00:10:10::/64"
		net.Servers[0].Inbounds[0].AddressV6 = "fd00:10:10::1/64"
		net.Servers[1].Inbounds[0].SubnetV6 = "fd00:10:20::/64"
		net.Servers[1].Inbounds[0].AddressV6 = "fd00:10:20::1/64"
		net.Servers[0].Outbounds[1].Address = append(net.Servers[0].Outbounds[1].Address, "fd00:10:20::2/128")
		net.Servers[0].Outbounds[2].Address = append(net.Servers[0].Outbounds[2].Address, "fd00:10:20::3/128")
		net.Clients[0].AddressV6 = "fd00:10:10::2/128"
		net.Clients[1].AddressV6 = "fd00:10:10::3/128"
		net.Clients[2].AddressV6 = "fd00:10:10::4/128"
		res := Validate(net)
		if res.HasErrors() {
			t.Fatalf("expected valid dual-stack network, got: %v", res.Err())
		}
	})

	t.Run("rejects overlapping IPv6 subnets", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		priv, pub := mustKeyPair(t)
		net.Servers[0].Inbounds[0].SubnetV6 = "fd00:10:10::/64"
		net.Servers[0].Inbounds[0].AddressV6 = "fd00:10:10::1/64"
		net.Servers[0].Inbounds = append(net.Servers[0].Inbounds, state.Inbound{
			ID:              "ru-awg-in-2",
			ObfuscationMode: state.ObfuscationPlain,
			ListenPort:      51821,
			Subnet:          "10.30.0.0/24",
			Address:         "10.30.0.1/24",
			SubnetV6:        "fd00:10:10::/64",
			AddressV6:       "fd00:10:10::1/64",
			MTU:             1280,
			PrivateKey:      priv,
			PublicKey:       pub,
		})
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "overlaps") {
			t.Fatalf("expected overlapping IPv6 subnet error, got: %v", res.Err())
		}
	})

	t.Run("rejects client address_v6 when inbound has no subnet_v6", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Clients[0].AddressV6 = "fd00:10:10::2/128"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "to configure subnet_v6") {
			t.Fatalf("expected configure subnet_v6 error, got: %v", res.Err())
		}
	})

	t.Run("rejects duplicate client address_v6", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Inbounds[0].SubnetV6 = "fd00:10:10::/64"
		net.Servers[0].Inbounds[0].AddressV6 = "fd00:10:10::1/64"
		net.Clients[0].AddressV6 = "fd00:10:10::2/128"
		net.Clients[1].AddressV6 = "fd00:10:10::2/128"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "already assigned") {
			t.Fatalf("expected duplicate IPv6 already assigned error, got: %v", res.Err())
		}
	})

	t.Run("rejects out-of-subnet client address_v6", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Inbounds[0].SubnetV6 = "fd00:10:10::/64"
		net.Servers[0].Inbounds[0].AddressV6 = "fd00:10:10::1/64"
		net.Clients[0].AddressV6 = "fd00:99:99::2/128"
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "outside inbound subnet_v6") {
			t.Fatalf("expected outside subnet_v6 error, got: %v", res.Err())
		}
	})
}

func TestValidateServerLinkAddressAndIPv4MappedIPv6(t *testing.T) {
	t.Run("rejects malformed server_link address[1]", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Outbounds[1].Address = append(net.Servers[0].Outbounds[1].Address, "not-a-cidr")
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "invalid CIDR") {
			t.Fatalf("expected invalid CIDR error, got: %v", res.Err())
		}
		net.Servers[1].Inbounds[0].SubnetV6 = "fd00:10:20::/64"
		net.Servers[1].Inbounds[0].AddressV6 = "fd00:10:20::1/64"
		res = Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "must be a valid IPv6 /128") {
			t.Fatalf("expected valid IPv6 /128 error, got: %v", res.Err())
		}
	})

	t.Run("rejects more than 2 addresses on server_link", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[1].Inbounds[0].SubnetV6 = "fd00:10:20::/64"
		net.Servers[1].Inbounds[0].AddressV6 = "fd00:10:20::1/64"
		net.Servers[0].Outbounds[1].Address = append(net.Servers[0].Outbounds[1].Address, "fd00:10:20::2/128", "fd00:10:20::99/128")
		res := Validate(net)
		if !res.HasErrors() || !strings.Contains(res.Err().Error(), "at most 2 addresses") {
			t.Fatalf("expected at most 2 addresses error, got: %v", res.Err())
		}
	})

	t.Run("rejects IPv4-mapped IPv6 prefixes", func(t *testing.T) {
		net := buildValidAcceptanceNetwork(t)
		net.Servers[0].Inbounds[0].SubnetV6 = "::ffff:10.0.0.0/120"
		net.Servers[0].Inbounds[0].AddressV6 = "::ffff:10.0.0.1/120"
		net.Clients[0].AddressV6 = "::ffff:10.0.0.2/128"
		res := Validate(net)
		if !res.HasErrors() {
			t.Fatal("expected IPv4-mapped IPv6 prefixes to be rejected")
		}
		errMsg := res.Err().Error()
		for _, want := range []string{"subnet_v6", "address_v6"} {
			if !strings.Contains(errMsg, want) {
				t.Fatalf("expected %s error for IPv4-mapped IPv6, got:\n%s", want, errMsg)
			}
		}
	})
}
