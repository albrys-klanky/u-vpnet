package warp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/albrys-klanky/u-vpnet/internal/compiler/usingbox"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

func TestWARPGeneratorCompilesCleanlyAndNeverSendsPrivateKey(t *testing.T) {
	var seenKey string
	var seenAuth string
	var seenPatchBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == DefaultAPIPath:
			var req regRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			seenKey = req.Key
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "acc-warp-comp-1",
				"token": "tok-warp-comp-1",
				"config": map[string]any{
					"client_id": "4fPZ", // [225, 243, 217]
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
			})
		case r.Method == http.MethodPatch && r.URL.Path == DefaultAPIPath+"/acc-warp-comp-1":
			seenAuth = r.Header.Get("Authorization")
			b, _ := io.ReadAll(r.Body)
			seenPatchBody = string(b)
			_, _ = w.Write([]byte(`{"warp_enabled":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, err := NewClient(ClientOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	acc, err := cli.Register(context.Background())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Verify POST sent ONLY the public key (NEVER the private key!) and PATCH authenticated properly.
	if seenKey != acc.PublicKey || seenKey == acc.PrivateKey {
		t.Fatalf("POST /reg key mismatch or private key leaked: seen=%q pub=%q", seenKey, acc.PublicKey)
	}
	if seenAuth != "Bearer tok-warp-comp-1" {
		t.Fatalf("unexpected PATCH Authorization header: %q", seenAuth)
	}
	if strings.TrimSpace(seenPatchBody) != `{"warp_enabled":true}` {
		t.Fatalf("unexpected PATCH body: %q", seenPatchBody)
	}

	// Build both plain+IPv6 and obfuscated client_only outbounds and verify validator + u-sing-box compilation!
	obObf, err := acc.ToOutbound(OutboundOptions{
		ID:               "ru-warp",
		Obfuscate:        true,
		EndpointOverride: "188.114.96.1:2408",
		MTU:              1280,
		IncludeIPv6:      true,
	})
	if err != nil {
		t.Fatalf("ToOutbound obfuscated: %v", err)
	}
	if obObf.AWGServer != nil {
		t.Fatal("WARP outbound must NEVER set wire-mutating awg_server fields")
	}
	if len(obObf.Address) != 2 || obObf.Address[0] != "172.16.0.2/32" || obObf.Address[1] != "2606:4700:110:8f03::2/128" {
		t.Fatalf("unexpected IPv4/IPv6 addresses: %v", obObf.Address)
	}

	fp, _ := sshclient.GenerateRandomFingerprint()
	netState := state.NewNetwork("warp-compile-test", state.EngineTypeUSingBox)
	netState.Servers = []state.Server{
		{
			ID:        "ru-vps",
			Host:      "198.51.100.10",
			SSH:       state.SSHConfig{Port: 22, User: "ubuntu", HostKeyFingerprint: fp},
			Outbounds: []state.Outbound{*obObf},
		},
	}
	if err := validator.Validate(netState).Err(); err != nil {
		t.Fatalf("validator rejected WARP outbound: %v", err)
	}

	comp := usingbox.New()
	compiled, err := comp.CompileServer(netState, "ru-vps")
	if err != nil {
		t.Fatalf("CompileServer: %v", err)
	}
	compiledStr := string(compiled)
	if strings.Contains(compiledStr, `"type": "wireguard"`) {
		t.Fatal(`INVARIANT VIOLATION: compiled WARP config emitted "type": "wireguard"`)
	}

	var doc struct {
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal(compiled, &doc); err != nil {
		t.Fatalf("unmarshal compiled JSON: %v", err)
	}
	if len(doc.Endpoints) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(doc.Endpoints))
	}
	ep := doc.Endpoints[0]
	if ep["type"] != "awg" || ep["tag"] != "ru-warp" {
		t.Fatalf("unexpected endpoint type/tag: %+v", ep)
	}
	// Wire-mutating AWG fields MUST be absent when reserved is set!
	for _, forbidden := range []string{"s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "header_protection_key", "random_trailers", "disable_cookies", "listen_port"} {
		if _, exists := ep[forbidden]; exists {
			t.Fatalf("WARP client_only endpoint must not emit %q:\n%s", forbidden, compiledStr)
		}
	}
	// Client-side obfuscation fields MUST be present!
	for _, want := range []string{"jc", "jmin", "jmax", "i1"} {
		if _, exists := ep[want]; !exists {
			t.Fatalf("obfuscated WARP endpoint missing %q:\n%s", want, compiledStr)
		}
	}
}

func TestWARPErrorResponsesSanitizeSecrets(t *testing.T) {
	const sentinelAccount = "secret-warp-account-9999-8888"
	const sentinelToken = "secret-warp-bearer-token-xyz123"

	t.Run("PATCH HTTP 403 error body redacts account_id and token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    sentinelAccount,
					"token": sentinelToken,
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
				// Simulate upstream error body echoing back sensitive token and account ID.
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"errors":[{"code":403,"message":"denied for ` + sentinelAccount + ` token=` + sentinelToken + `"}]}`))
			}
		}))
		defer srv.Close()

		cli, err := NewClient(ClientOptions{BaseURL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		_, err = cli.Register(context.Background())
		if err == nil {
			t.Fatal("expected PATCH 403 error")
		}
		if strings.Contains(err.Error(), sentinelToken) {
			t.Fatalf("SECRET LEAK: WARP token appeared in error message: %v", err)
		}
		if strings.Contains(err.Error(), sentinelAccount) {
			t.Fatalf("SECRET LEAK: WARP account_id appeared in error message: %v", err)
		}
	})

	t.Run("PATCH transport error redacts account_id from URL and url.Error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    sentinelAccount,
					"token": sentinelToken,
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
				// Hijack and immediately close the connection to trigger a transport-level *url.Error!
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusInternalServerError)
			}
		}))
		defer srv.Close()

		cli, err := NewClient(ClientOptions{BaseURL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		_, err = cli.Register(context.Background())
		if err == nil {
			t.Fatal("expected PATCH transport error")
		}
		if strings.Contains(err.Error(), sentinelAccount) {
			t.Fatalf("SECRET LEAK: WARP account_id appeared in PATCH transport error: %v", err)
		}
		if strings.Contains(err.Error(), sentinelToken) {
			t.Fatalf("SECRET LEAK: WARP token appeared in PATCH transport error: %v", err)
		}
		if !strings.Contains(err.Error(), "/<redacted>") {
			t.Fatalf("expected redacted PATCH path in error, got: %v", err)
		}
	})

	t.Run("safeWARPErrorSummary truncates multi-byte UTF-8 cleanly by rune count", func(t *testing.T) {
		longCyrillic := strings.Repeat("ошибка", 40) // 240 runes, 480 bytes
		got := safeWARPErrorSummary([]byte(longCyrillic))
		if !utf8.ValidString(got) {
			t.Fatalf("safeWARPErrorSummary produced invalid UTF-8: %q", got)
		}
		if !strings.HasSuffix(got, "...") || len([]rune(strings.TrimSuffix(got, "..."))) != 160 {
			t.Fatalf("expected 160 runes + ellipsis, got %d runes: %q", len([]rune(got)), got)
		}
	})
}

func TestWARPProxyAndTunnelNeverBypassDirectly(t *testing.T) {
	apiSrv, _ := startMockWARPAPI(t)
	defer apiSrv.Close()

	t.Run("HTTP proxy intercepts all traffic and never falls back to direct", func(t *testing.T) {
		var proxyHits atomic.Int32
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxyHits.Add(1)
			// Forward plain HTTP proxy request to apiSrv
			outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			outReq.Header = r.Header.Clone()
			resp, err := http.DefaultTransport.RoundTrip(outReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vals := range resp.Header {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}))
		defer proxySrv.Close()

		cli, err := NewClient(ClientOptions{
			BaseURL:  apiSrv.URL,
			ProxyURL: proxySrv.URL,
		})
		if err != nil {
			t.Fatalf("NewClient with proxy: %v", err)
		}
		if _, err := cli.Register(context.Background()); err != nil {
			t.Fatalf("Register via HTTP proxy: %v", err)
		}
		if proxyHits.Load() < 2 {
			t.Fatalf("expected both POST and PATCH to traverse proxy (>=2 hits), got %d", proxyHits.Load())
		}

		// Close proxy and verify Register FAILS instead of bypassing directly to apiSrv!
		proxySrv.Close()
		if _, err := cli.Register(context.Background()); err == nil {
			t.Fatal("SECURITY VIOLATION: WARP client bypassed closed HTTP proxy and connected directly!")
		}
	})

	t.Run("DialContext failure never falls back to direct local dial", func(t *testing.T) {
		var tunnelAttempts atomic.Int32
		cli, err := NewClient(ClientOptions{
			BaseURL: apiSrv.URL,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				tunnelAttempts.Add(1)
				return nil, errors.New("simulated tunnel closed")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cli.Register(context.Background()); err == nil {
			t.Fatal("SECURITY VIOLATION: WARP client bypassed failing DialContext and connected directly!")
		}
		if tunnelAttempts.Load() == 0 {
			t.Fatal("expected DialContext to be invoked")
		}
	})
}
