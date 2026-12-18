package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

func TestCLIServerProbeMTUAndApply(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	const pathMTU = 1460

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		fields := strings.Fields(cmd)
		size := -1
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "-s" {
				size, _ = strconv.Atoi(fields[i+1])
			}
		}
		if size >= 0 && size+ops.IPv4ICMPHeaderOverhead <= pathMTU {
			return "ok\n", "", 0
		}
		return "", "ping: local error: message too long, mtu=1460\n", 1
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Seed RU-VPS -> NL-VPS with AWG31 S4=12 + CPA=0-32 on NL inbound.
	ruWarpPriv, ruWarpPub, _ := crypto.GenerateKeyPair()
	_, warpPeerPub, _ := crypto.GenerateKeyPair()
	nlInPriv, nlInPub, _ := crypto.GenerateKeyPair()
	hpk, _ := crypto.GenerateRandomKey32()
	linkPriv, linkPub, _ := crypto.GenerateKeyPair()

	netState := state.NewNetwork("mtu-cli", state.EngineTypeUSingBox)
	netState.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Host: srv.Host,
			SSH: state.SSHConfig{
				Port:               srv.Port,
				User:               "ubuntu",
				KeyPath:            srv.ClientKey,
				HostKeyFingerprint: srv.Fingerprint,
			},
			Outbounds: []state.Outbound{
				{
					ID:              "ru-warp",
					Kind:            state.OutboundKindWARP,
					ObfuscationMode: state.ObfuscationPlain,
					MTU:             1280,
					PrivateKey:      ruWarpPriv,
					PublicKey:       ruWarpPub,
					Address:         []string{"172.16.0.2/32"},
					Peer: &state.OutboundPeer{
						Address:    "162.159.192.5",
						Port:       2408,
						PublicKey:  warpPeerPub,
						AllowedIPs: []string{"0.0.0.0/0"},
					},
				},
				{
					ID:              "link-nl",
					Kind:            state.OutboundKindServerLink,
					ObfuscationMode: state.ObfuscationAWG31,
					MTU:             1180,
					TargetServerID:  "nl-vps",
					TargetInboundID: "nl-in",
					PrivateKey:      linkPriv,
					PublicKey:       linkPub,
					Address:         []string{"10.20.0.2/32"},
					AWGClient: &state.AWGClientConfig{
						ContentPaddingAddition: "0-32",
					},
				},
			},
		},
		{
			ID:   "nl-vps",
			Host: "203.0.113.20",
			SSH: state.SSHConfig{
				Port:               22,
				User:               "ubuntu",
				HostKeyFingerprint: phase2FP("nl-vps"),
			},
			Inbounds: []state.Inbound{
				{
					ID:              "nl-in",
					ObfuscationMode: state.ObfuscationAWG31,
					ListenPort:      51820,
					Subnet:          "10.20.0.0/24",
					Address:         "10.20.0.1/24",
					MTU:             1400,
					PrivateKey:      nlInPriv,
					PublicKey:       nlInPub,
					AWG: &state.AWGServerConfig{
						S1: 12, S2: 12, S3: 12, S4: 12,
						H1: "1", H2: "2", H3: "3", H4: "4",
						HeaderProtectionKey: hpk,
					},
				},
			},
		},
	}
	if err := state.Save(stateFile, netState, func(n *state.Network) error { return validator.Validate(n).Err() }); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		app := NewApp("test", "mtu")
		app.Out = &out
		app.Err = &errBuf
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("u-vpnet %v failed: %v\n%s\n%s", args, err, out.String(), errBuf.String())
		}
		return out.String()
	}

	// 1. Read-only JSON probe targeting server ID "nl-vps"
	raw := runCLI("server", "probe-mtu", "ru-vps", "--outbound", "link-nl", "--json")
	var doc struct {
		TargetHost      string `json:"target_host"`
		PathMTU         int    `json:"path_mtu"`
		OverheadWorst   int    `json:"overhead_worst"`
		OverheadTypical int    `json:"overhead_typical"`
		RecommendedMTU  int    `json:"recommended_mtu"`
		TypicalMTU      int    `json:"typical_mtu"`
		Applied         bool   `json:"applied"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal json: %v\n%s", err, raw)
	}
	// worst overhead = 60 + 12 + 32 = 104 -> 1460 - 104 = 1356
	// typical overhead = 60 + 12 = 72 -> 1460 - 72 = 1388
	if doc.TargetHost != "203.0.113.20" || doc.PathMTU != pathMTU || doc.RecommendedMTU != 1356 || doc.TypicalMTU != 1388 || doc.Applied {
		t.Fatalf("unexpected probe-mtu JSON result: %+v", doc)
	}

	// 2. Apply recommended worst-case MTU to link-nl
	applyOut := runCLI("server", "probe-mtu", "ru-vps", "--outbound", "link-nl", "--apply")
	if !strings.Contains(applyOut, "Applied MTU=1356") {
		t.Fatalf("expected Applied MTU=1356, got:\n%s", applyOut)
	}
	loaded, err := state.Load(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	ruSrv, _ := loaded.FindServer("ru-vps")
	ob, _ := ruSrv.FindOutbound("link-nl")
	if ob.MTU != 1356 {
		t.Fatalf("expected saved outbound MTU 1356, got %d", ob.MTU)
	}

	// 3. Apply typical MTU (without max CPA) explicitly
	runCLI("server", "probe-mtu", "ru-vps", "--outbound", "link-nl", "--apply", "--use-typical")
	loaded, _ = state.Load(stateFile)
	ruSrv, _ = loaded.FindServer("ru-vps")
	ob, _ = ruSrv.FindOutbound("link-nl")
	if ob.MTU != 1388 {
		t.Fatalf("expected saved typical outbound MTU 1388, got %d", ob.MTU)
	}

	// Verify state file stays 0600
	info, err := os.Stat(stateFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 on state file, err=%v info=%v", err, info)
	}
}

func TestCLIServerProbeMTUDetourCapBelowMinAndNote(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		return "ok\n", "", 0
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	pPriv, pPub, _ := crypto.GenerateKeyPair()
	_, wPeerPub, _ := crypto.GenerateKeyPair()
	nlInPriv, nlInPub, _ := crypto.GenerateKeyPair()
	hpk, _ := crypto.GenerateRandomKey32()
	linkPriv, linkPub, _ := crypto.GenerateKeyPair()

	netState := state.NewNetwork("mtu-detour-low", state.EngineTypeUSingBox)
	netState.Servers = []state.Server{
		{
			ID:   "ru-vps",
			Host: srv.Host,
			SSH: state.SSHConfig{
				Port:               srv.Port,
				User:               "ubuntu",
				KeyPath:            srv.ClientKey,
				HostKeyFingerprint: srv.Fingerprint,
			},
			Outbounds: []state.Outbound{
				{
					ID:              "tiny-parent",
					Kind:            state.OutboundKindWARP,
					ObfuscationMode: state.ObfuscationPlain,
					MTU:             600,
					PrivateKey:      pPriv,
					PublicKey:       pPub,
					Address:         []string{"172.16.0.2/32"},
					Peer: &state.OutboundPeer{
						Address:    "162.159.192.5",
						Port:       2408,
						PublicKey:  wPeerPub,
						AllowedIPs: []string{"0.0.0.0/0"},
					},
				},
				{
					ID:              "link-nl",
					Kind:            state.OutboundKindServerLink,
					ObfuscationMode: state.ObfuscationAWG31,
					Detour:          "tiny-parent",
					MTU:             576,
					TargetServerID:  "nl-vps",
					TargetInboundID: "nl-in",
					PrivateKey:      linkPriv,
					PublicKey:       linkPub,
					Address:         []string{"10.20.0.2/32"},
					AWGClient: &state.AWGClientConfig{
						ContentPaddingAddition: "0-32",
					},
				},
			},
		},
		{
			ID:   "nl-vps",
			Host: "203.0.113.20",
			SSH: state.SSHConfig{
				Port:               22,
				User:               "ubuntu",
				HostKeyFingerprint: phase2FP("nl-vps"),
			},
			Inbounds: []state.Inbound{
				{
					ID:              "nl-in",
					ObfuscationMode: state.ObfuscationAWG31,
					ListenPort:      51820,
					Subnet:          "10.20.0.0/24",
					Address:         "10.20.0.1/24",
					MTU:             1400,
					PrivateKey:      nlInPriv,
					PublicKey:       nlInPub,
					AWG: &state.AWGServerConfig{
						S1: 12, S2: 12, S3: 12, S4: 12,
						H1: "1", H2: "2", H3: "3", H4: "4",
						HeaderProtectionKey: hpk,
					},
				},
			},
		},
	}
	if err := state.Save(stateFile, netState, func(n *state.Network) error { return validator.Validate(n).Err() }); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "mtu")
		app.Out = &out
		app.Err = &errBuf
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	raw, err := runCLI("server", "probe-mtu", "ru-vps", "--outbound", "link-nl", "--json")
	if err != nil {
		t.Fatalf("probe-mtu failed: %v\n%s", err, raw)
	}
	var doc struct {
		RecommendedMTU int    `json:"recommended_mtu"`
		TypicalMTU     int    `json:"typical_mtu"`
		Warning        string `json:"warning"`
		Note           string `json:"note"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal json: %v\n%s", err, raw)
	}
	if doc.RecommendedMTU != 0 || doc.TypicalMTU != 0 {
		t.Fatalf("expected recommended_mtu=0 and typical_mtu=0 when capped below 576, got %+v", doc)
	}
	if !strings.Contains(doc.Warning, "< 576") {
		t.Fatalf("expected warning mentioning < 576, got %q", doc.Warning)
	}
	if !strings.Contains(doc.Note, "host underlay path") || !strings.Contains(doc.Note, "tiny-parent") {
		t.Fatalf("expected detour underlay note, got %q", doc.Note)
	}

	if _, err := runCLI("server", "probe-mtu", "ru-vps", "--outbound", "link-nl", "--apply"); err == nil {
		t.Fatal("expected --apply to refuse recommended_mtu=0")
	}
}
