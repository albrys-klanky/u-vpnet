package warp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

func startMockWARPAPI(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var patchCalled atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == DefaultAPIPath:
			var req regRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Key == "" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			resp := map[string]any{
				"id":    "11111111-2222-3333-4444-555555555555",
				"token": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				"config": map[string]any{
					"client_id": "4fPZ", // base64 -> [225, 243, 217]
					"interface": map[string]any{
						"addresses": map[string]any{
							"v4": "172.16.0.2",
							"v6": "2606:4700:110:8f03::2",
						},
					},
					"peers": []map[string]any{
						{
							"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							"endpoint": map[string]any{
								"v4":   "162.159.192.5:2408",
								"host": "engage.cloudflareclient.com:2408",
							},
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)

		case r.Method == http.MethodPatch && r.URL.Path == DefaultAPIPath+"/11111111-2222-3333-4444-555555555555":
			if r.Header.Get("Authorization") != "Bearer aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			patchCalled.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"warp_enabled":true}`))

		default:
			http.NotFound(w, r)
		}
	}))
	return srv, &patchCalled
}

func TestWARPRegisterAndObfuscatedOutbound(t *testing.T) {
	apiSrv, patchCalled := startMockWARPAPI(t)
	defer apiSrv.Close()

	cli, err := NewClient(ClientOptions{BaseURL: apiSrv.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	acc, err := cli.Register(context.Background())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if patchCalled.Load() != 1 {
		t.Fatalf("expected PATCH warp_enabled=true to be called once, got %d", patchCalled.Load())
	}
	if len(acc.Reserved) != 3 || acc.Reserved[0] != 225 || acc.Reserved[1] != 243 || acc.Reserved[2] != 217 {
		t.Fatalf("expected reserved [225 243 217], got %v", acc.Reserved)
	}

	ob, err := acc.ToOutbound(OutboundOptions{
		ID:               "ru-warp",
		Obfuscate:        true,
		EndpointOverride: "188.114.96.1:2408",
		MTU:              1280,
	})
	if err != nil {
		t.Fatalf("ToOutbound: %v", err)
	}
	if ob.ObfuscationMode != state.ObfuscationClientOnly || ob.AWGClient == nil || ob.Peer.Address != "188.114.96.1" {
		t.Fatalf("unexpected outbound: %+v", ob)
	}

	// Validate generated outbound inside a state.Network against validator invariants!
	netState := state.NewNetwork("warp-test", state.EngineTypeUSingBox)
	fp, _ := sshclient.GenerateRandomFingerprint()
	netState.Servers = []state.Server{
		{
			ID:        "ru-vps",
			Host:      "198.51.100.10",
			SSH:       state.SSHConfig{Port: 22, User: "ubuntu", HostKeyFingerprint: fp},
			Outbounds: []state.Outbound{*ob},
		},
	}
	if err := validator.Validate(netState).Err(); err != nil {
		t.Fatalf("validator rejected generated WARP outbound: %v", err)
	}
}

func TestWARPRegisterViaSSHServerTunnel(t *testing.T) {
	apiSrv, patchCalled := startMockWARPAPI(t)
	defer apiSrv.Close()

	tmp := t.TempDir()
	sshSrv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		if strings.Contains(cmd, "ping -c 1") {
			return "FAIL 162.159.192.5:2408 0\nOK 188.114.96.1:2408 14.2\nOK 162.159.193.10:2408 28.5\n", "", 0
		}
		return "ok\n", "", 0
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer sshSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	runner, err := sshclient.Dial(ctx, sshSrv.Host, state.SSHConfig{
		Port:               sshSrv.Port,
		User:               "ubuntu",
		KeyPath:            sshSrv.ClientKey,
		HostKeyFingerprint: sshSrv.Fingerprint,
	}, sshclient.DialOptions{})
	if err != nil {
		t.Fatalf("Dial mock SSH: %v", err)
	}
	defer runner.Close()

	// Register via SSH tunnel (direct-tcpip forwarding)!
	cli, err := NewClient(ClientOptions{
		BaseURL:     apiSrv.URL,
		DialContext: runner.DialContext,
	})
	if err != nil {
		t.Fatalf("NewClient via SSH: %v", err)
	}
	acc, err := cli.Register(ctx)
	if err != nil {
		t.Fatalf("Register via SSH tunnel: %v", err)
	}
	if patchCalled.Load() != 1 || acc.ClientID != "4fPZ" {
		t.Fatalf("unexpected tunneled registration: %+v", acc)
	}

	// Probe endpoints via SSH
	probes, err := ProbeEndpoints(ctx, runner, DefaultProbeEndpoints[:3])
	if err != nil {
		t.Fatalf("ProbeEndpoints: %v", err)
	}
	if len(probes) != 3 || !probes[0].Reachable || probes[0].Endpoint != "188.114.96.1:2408" {
		t.Fatalf("expected fastest reachable 188.114.96.1:2408 first, got %+v", probes)
	}
}

func TestWARPRejectsPatchFalseAndPortZeroAndProbesIPv6(t *testing.T) {
	// 1. PATCH returning warp_enabled:false must fail Register.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "acc-1",
				"token": "tok-1",
				"config": map[string]any{
					"client_id": "4fPZ",
					"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2"}},
					"peers": []map[string]any{{
						"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
						"endpoint":   map[string]any{"v4": "162.159.192.5:2408"},
					}},
				},
			})
		case http.MethodPatch:
			_, _ = w.Write([]byte(`{"warp_enabled":false}`))
		}
	}))
	defer srv.Close()

	cli, err := NewClient(ClientOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Register(context.Background()); err == nil || !strings.Contains(err.Error(), "did not confirm warp_enabled=true") {
		t.Fatalf("expected warp_enabled confirmation error, got: %v", err)
	}

	// 2. EndpointOverride with port 0 must be rejected.
	acc := &Account{
		PrivateKey:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PublicKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPubKey:   "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		AddressV4:    "172.16.0.2/32",
		EndpointHost: "162.159.192.5",
		EndpointPort: 2408,
	}
	if _, err := acc.ToOutbound(OutboundOptions{ID: "w1", EndpointOverride: "162.159.192.5:0"}); err == nil {
		t.Fatal("expected port 0 EndpointOverride to be rejected")
	}

	// 3. IPv6 ProbeEndpoints uses ping -6 and nc -6 and avoids double-pinging.
	tmp := t.TempDir()
	var capturedCmd string
	sshSrv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		capturedCmd = cmd
		return "OK [2606:4700:d0::a29f:c001]:2408 11.4\n", "", 0
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sshSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runner, err := sshclient.Dial(ctx, sshSrv.Host, state.SSHConfig{
		Port:               sshSrv.Port,
		User:               "ubuntu",
		KeyPath:            sshSrv.ClientKey,
		HostKeyFingerprint: sshSrv.Fingerprint,
	}, sshclient.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	probes, err := ProbeEndpoints(ctx, runner, []string{"[2606:4700:d0::a29f:c001]:2408"})
	if err != nil {
		t.Fatalf("ProbeEndpoints IPv6: %v", err)
	}
	if len(probes) != 1 || !probes[0].Reachable || probes[0].Endpoint != "[2606:4700:d0::a29f:c001]:2408" {
		t.Fatalf("unexpected IPv6 probe result: %+v", probes)
	}
	if !strings.Contains(capturedCmd, "ping -6") || !strings.Contains(capturedCmd, "nc -6") {
		t.Fatalf("expected ping -6 and nc -6 in probe command, got:\n%s", capturedCmd)
	}
	if strings.Count(capturedCmd, "ping -6") != 1 {
		t.Fatalf("expected single ping invocation per endpoint, got:\n%s", capturedCmd)
	}
}
