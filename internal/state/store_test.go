package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreAtomicSaveAndBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "network.json")

	net := NewNetwork("test-net", EngineTypeUSingBox)

	// Validation failure must abort before writing file.
	if err := Save(path, net, func(*Network) error { return errors.New("boom") }); err == nil {
		t.Fatal("expected Save to fail when validator returns error")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file must not be created when validation fails")
	}

	// Plain save creates 0600 file.
	if err := Save(path, net, nil); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}

	// Second save creates .bak backup and preserves CPS tags unescaped.
	net.NetworkName = "test-net-v2"
	net.Servers = append(net.Servers, Server{
		ID: "s1",
		Outbounds: []Outbound{
			{
				ID:        "ob1",
				AWGClient: &AWGClientConfig{I1: "<b 0xc700><r 8>"},
				Peer:      &OutboundPeer{Reserved: ReservedBytes{225, 243, 217}},
			},
		},
	})
	if err := Save(path, net, nil); err != nil {
		t.Fatalf("Save v2: %v", err)
	}
	bakInfo, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatalf("expected .bak file: %v", err)
	}
	if bakInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected .bak mode 0600, got %o", bakInfo.Mode().Perm())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(raw), `"<b 0xc700><r 8>"`) {
		t.Fatalf("expected unescaped CPS tag in saved JSON:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), "[225,243,217]") && !strings.Contains(string(raw), "225") {
		t.Fatalf("expected integer array reserved in saved JSON:\n%s", string(raw))
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.NetworkName != "test-net-v2" {
		t.Fatalf("got %q, want test-net-v2", loaded.NetworkName)
	}
	gotRes := loaded.Servers[0].Outbounds[0].Peer.Reserved
	if len(gotRes) != 3 || gotRes[0] != 225 || gotRes[1] != 243 || gotRes[2] != 217 {
		t.Fatalf("unexpected reserved round-trip: %v", gotRes)
	}
}

func TestIPAMAllocation(t *testing.T) {
	addr, err := DefaultInboundAddress("10.10.0.0/24")
	if err != nil || addr != "10.10.0.1/24" {
		t.Fatalf("DefaultInboundAddress got (%q, %v)", addr, err)
	}

	net := NewNetwork("ipam", EngineTypeUSingBox)
	net.Servers = append(net.Servers, Server{
		ID: "s1",
		Inbounds: []Inbound{
			{ID: "in1", Subnet: "10.10.0.0/29", Address: "10.10.0.1/29"},
		},
	})
	net.Clients = append(net.Clients, Client{
		ID: "c1", ServerID: "s1", InboundID: "in1", Address: "10.10.0.2/32",
	})
	net.Servers = append(net.Servers, Server{
		ID: "s2",
		Outbounds: []Outbound{
			{
				ID:              "link1",
				Kind:            OutboundKindServerLink,
				TargetServerID:  "s1",
				TargetInboundID: "in1",
				Address:         []string{"10.10.0.3/32"},
			},
		},
	})

	next, err := net.AllocateInboundIP("s1", "in1")
	if err != nil {
		t.Fatalf("AllocateInboundIP: %v", err)
	}
	if next != "10.10.0.4/32" {
		t.Fatalf("got %q, want 10.10.0.4/32", next)
	}
}

func TestServerEndpointAddrIPv6(t *testing.T) {
	v4 := Server{Host: "198.51.100.10"}
	if got := v4.EndpointAddr(51820); got != "198.51.100.10:51820" {
		t.Fatalf("IPv4 EndpointAddr = %q, want 198.51.100.10:51820", got)
	}
	v6 := Server{Host: "2001:db8::1"}
	if got := v6.EndpointAddr(51820); got != "[2001:db8::1]:51820" {
		t.Fatalf("IPv6 EndpointAddr = %q, want [2001:db8::1]:51820", got)
	}
}

func TestLoadWithPassphraseFuncSingleRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "network.json")
	net := NewNetwork("single-read", EngineTypeUSingBox)
	if err := Save(path, net, nil); err != nil {
		t.Fatalf("Save: %v", err)
	}

	called := false
	loaded, wasEnc, _, err := LoadWithPassphraseFunc(path, func() (string, error) {
		called = true
		return "unused", nil
	})
	if err != nil || wasEnc || called || loaded.NetworkName != "single-read" {
		t.Fatalf("plaintext LoadWithPassphraseFunc: loaded=%+v wasEnc=%v called=%v err=%v", loaded, wasEnc, called, err)
	}

	if err := EncryptFile(path, "topsecret", nil); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}
	loaded, wasEnc, gotPass, err := LoadWithPassphraseFunc(path, func() (string, error) {
		called = true
		return "topsecret", nil
	})
	if err != nil || !wasEnc || !called || gotPass != "topsecret" || loaded.NetworkName != "single-read" {
		t.Fatalf("encrypted LoadWithPassphraseFunc: loaded=%+v wasEnc=%v called=%v pass=%q err=%v", loaded, wasEnc, called, gotPass, err)
	}
}
