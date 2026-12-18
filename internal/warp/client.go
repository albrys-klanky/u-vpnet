package warp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"golang.org/x/net/proxy"
)

const (
	DefaultAPIBaseURL  = "https://api.cloudflareclient.com"
	DefaultAPIPath     = "/v0a2158/reg"
	DefaultWARPHost    = "162.159.192.5"
	DefaultWARPPort    = 2408
	DefaultWARPUserAgt = "okhttp/3.12.1"
)

// DefaultProbeEndpoints is a curated set of Cloudflare WARP Anycast IPv4:port endpoints
// commonly reachable even under restrictive ISP filtering.
var DefaultProbeEndpoints = []string{
	"162.159.192.5:2408",
	"162.159.193.10:2408",
	"162.159.195.1:2408",
	"188.114.96.1:2408",
	"188.114.97.1:2408",
	"162.159.192.1:500",
	"162.159.193.1:1701",
	"162.159.195.5:4500",
}

// Client interacts with the native Cloudflare WARP registration API.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

// ClientOptions configures transport routing for WARP API requests.
type ClientOptions struct {
	BaseURL     string
	ProxyURL    string
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	Timeout     time.Duration
}

// NewClient builds a WARP API client supporting direct HTTPS, HTTP/SOCKS5 proxy, or SSH tunnel DialContext.
func NewClient(opts ClientOptions) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {
		base = DefaultAPIBaseURL
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	tr := &http.Transport{
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}

	switch {
	case opts.DialContext != nil:
		tr.DialContext = opts.DialContext
	case strings.TrimSpace(opts.ProxyURL) != "":
		u, err := url.Parse(strings.TrimSpace(opts.ProxyURL))
		if err != nil {
			return nil, fmt.Errorf("parse --proxy URL: %w", err)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			tr.Proxy = http.ProxyURL(u)
		case "socks5", "socks5h":
			var auth *proxy.Auth
			if u.User != nil {
				pw, _ := u.User.Password()
				auth = &proxy.Auth{User: u.User.Username(), Password: pw}
			}
			dialer, err := proxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: timeout})
			if err != nil {
				return nil, fmt.Errorf("configure SOCKS5 proxy: %w", err)
			}
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if cd, ok := dialer.(proxy.ContextDialer); ok {
					return cd.DialContext(ctx, network, addr)
				}
				return dialer.Dial(network, addr)
			}
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q (supported: http, https, socks5, socks5h)", u.Scheme)
		}
	default:
		d := &net.Dialer{Timeout: timeout}
		tr.DialContext = d.DialContext
	}

	return &Client{
		BaseURL: base,
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   timeout,
		},
	}, nil
}

// Account holds the registered Cloudflare WARP device credentials and WireGuard parameters.
type Account struct {
	AccountID    string
	Token        string
	ClientID     string
	Reserved     []uint8
	PrivateKey   string
	PublicKey    string
	PeerPubKey   string
	EndpointHost string
	EndpointPort int
	AddressV4    string
	AddressV6    string
	CreatedAt    string
}

type regRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FCMToken  string `json:"fcm_token"`
	TOS       string `json:"tos"`
	Model     string `json:"model"`
	Type      string `json:"type"`
	Locale    string `json:"locale"`
}

type regResponse struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4   string `json:"v4"`
				V6   string `json:"v6"`
				Host string `json:"host"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

// Register performs native Cloudflare WARP registration:
// 1) generates a fresh X25519 key pair,
// 2) POST /v0a2158/reg,
// 3) PATCH /v0a2158/reg/{id} with {"warp_enabled": true},
// 4) decodes config.client_id into the 3-byte reserved header.
func (c *Client) Register(ctx context.Context) (*Account, error) {
	privKey, pubKey, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate WARP X25519 key pair: %w", err)
	}

	reqBody := regRequest{
		Key:       pubKey,
		InstallID: "",
		FCMToken:  "",
		TOS:       time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Model:     "PC",
		Type:      "Android",
		Locale:    "en_US",
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	regURL := c.BaseURL + DefaultAPIPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	setWARPHeaders(req, "")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", regURL, err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read WARP registration response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("WARP registration failed: HTTP %d (%s)", resp.StatusCode, safeWARPErrorSummary(bodyBytes))
	}

	var reg regResponse
	if err := json.Unmarshal(bodyBytes, &reg); err != nil {
		return nil, fmt.Errorf("parse WARP registration JSON: %w", err)
	}
	if reg.ID == "" || reg.Token == "" {
		return nil, errors.New("WARP registration response missing id or token")
	}

	// Step 2: Enable WARP on the newly registered device.
	escapedID := url.PathEscape(reg.ID)
	patchURL := fmt.Sprintf("%s%s/%s", c.BaseURL, DefaultAPIPath, escapedID)
	redactedPatchURL := fmt.Sprintf("%s%s/<redacted>", c.BaseURL, DefaultAPIPath)
	patchReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, strings.NewReader(`{"warp_enabled":true}`))
	if err != nil {
		return nil, fmt.Errorf("build PATCH %s: %w", redactedPatchURL, sanitizeTransportErr(err, reg.ID, escapedID, reg.Token))
	}
	setWARPHeaders(patchReq, reg.Token)

	patchResp, err := c.HTTPClient.Do(patchReq)
	if err != nil {
		return nil, fmt.Errorf("PATCH %s: %w", redactedPatchURL, sanitizeTransportErr(err, reg.ID, escapedID, reg.Token))
	}
	defer patchResp.Body.Close()
	patchBody, err := io.ReadAll(io.LimitReader(patchResp.Body, 1*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read WARP enable (PATCH) response: %w", err)
	}
	if patchResp.StatusCode < 200 || patchResp.StatusCode >= 300 {
		return nil, fmt.Errorf("WARP enable (PATCH) failed: HTTP %d (%s)", patchResp.StatusCode, safeWARPErrorSummary(patchBody, reg.Token, reg.ID, escapedID))
	}
	var patchStatus struct {
		WarpEnabled bool `json:"warp_enabled"`
	}
	if err := json.Unmarshal(patchBody, &patchStatus); err != nil {
		return nil, fmt.Errorf("parse WARP enable (PATCH) response JSON: %w", err)
	}
	if !patchStatus.WarpEnabled {
		return nil, errors.New("WARP enable (PATCH) did not confirm warp_enabled=true")
	}

	reserved, err := crypto.DecodeWARPClientID(reg.Config.ClientID)
	if err != nil {
		return nil, fmt.Errorf("decode WARP client_id %q: %w", reg.Config.ClientID, err)
	}

	if len(reg.Config.Peers) == 0 || reg.Config.Peers[0].PublicKey == "" {
		return nil, errors.New("WARP response missing peer public_key")
	}
	peer := reg.Config.Peers[0]
	epHost, epPort := parseEndpointOrDefault(peer.Endpoint.V4, peer.Endpoint.Host)

	v4 := normalizeAddr(reg.Config.Interface.Addresses.V4, "/32")
	if v4 == "" {
		v4 = "172.16.0.2/32"
	}
	v6 := normalizeAddr(reg.Config.Interface.Addresses.V6, "/128")

	return &Account{
		AccountID:    reg.ID,
		Token:        reg.Token,
		ClientID:     reg.Config.ClientID,
		Reserved:     reserved,
		PrivateKey:   privKey,
		PublicKey:    pubKey,
		PeerPubKey:   peer.PublicKey,
		EndpointHost: epHost,
		EndpointPort: epPort,
		AddressV4:    v4,
		AddressV6:    v6,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// OutboundOptions converts a registered Account into a state.Outbound.
type OutboundOptions struct {
	ID               string
	Detour           string
	Obfuscate        bool
	EndpointOverride string
	MTU              int
	IncludeIPv6      bool
}

// ToOutbound builds a state.Outbound ready for insertion into network.json.
func (a *Account) ToOutbound(opts OutboundOptions) (*state.Outbound, error) {
	if opts.ID == "" {
		return nil, errors.New("outbound ID is required")
	}
	epHost, epPort := a.EndpointHost, a.EndpointPort
	if strings.TrimSpace(opts.EndpointOverride) != "" {
		h, p, err := splitHostPortStrict(opts.EndpointOverride)
		if err != nil {
			return nil, fmt.Errorf("invalid --endpoint %q: %w", opts.EndpointOverride, err)
		}
		epHost, epPort = h, p
	}
	if epHost == "" {
		epHost = DefaultWARPHost
	}
	if epPort <= 0 {
		epPort = DefaultWARPPort
	}

	mtu := opts.MTU
	if mtu <= 0 {
		mtu = 1280
	}

	addrs := []string{a.AddressV4}
	if opts.IncludeIPv6 && a.AddressV6 != "" {
		addrs = append(addrs, a.AddressV6)
	}

	mode := state.ObfuscationPlain
	var awgClient *state.AWGClientConfig
	if opts.Obfuscate {
		mode = state.ObfuscationClientOnly
		awgClient = awg.ClientOnlyObfuscationPreset()
	}

	return &state.Outbound{
		ID:              opts.ID,
		Kind:            state.OutboundKindWARP,
		ObfuscationMode: mode,
		Detour:          opts.Detour,
		MTU:             mtu,
		PrivateKey:      a.PrivateKey,
		PublicKey:       a.PublicKey,
		Address:         addrs,
		Peer: &state.OutboundPeer{
			Address:             epHost,
			Port:                epPort,
			PublicKey:           a.PeerPubKey,
			AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
			PersistentKeepalive: "25",
			Reserved:            state.ReservedBytes(a.Reserved),
		},
		AWGClient: awgClient,
		WARPMeta: &state.WARPMeta{
			AccountID: a.AccountID,
			Token:     a.Token,
			ClientID:  a.ClientID,
			CreatedAt: a.CreatedAt,
		},
	}, nil
}

// ProbeResult represents a single WARP endpoint reachability probe from a target VPS.
type ProbeResult struct {
	Endpoint  string  `json:"endpoint"`
	Reachable bool    `json:"reachable"`
	LatencyMS float64 `json:"latency_ms,omitempty"`
}

// ProbeEndpoints tests UDP and reachability of candidate WARP endpoints from a target server via SSH.
// Host and port are parsed in Go using net.SplitHostPort to support both IPv4 and bracketed IPv6 endpoints.
func ProbeEndpoints(ctx context.Context, r sshclient.Runner, candidates []string) ([]ProbeResult, error) {
	if len(candidates) == 0 {
		candidates = DefaultProbeEndpoints
	}
	var sb strings.Builder
	sb.WriteString("probe_one() {\n")
	sb.WriteString("  ep=\"$1\"; host=\"$2\"; port=\"$3\"; is_v6=\"$4\"\n")
	sb.WriteString("  udp_ok=1\n")
	sb.WriteString("  if command -v nc >/dev/null 2>&1; then\n")
	sb.WriteString("    if [ \"$is_v6\" = \"1\" ]; then nc -6 -uz -w 1 \"$host\" \"$port\" >/dev/null 2>&1 || udp_ok=0; else nc -4 -uz -w 1 \"$host\" \"$port\" >/dev/null 2>&1 || udp_ok=0; fi\n")
	sb.WriteString("  fi\n")
	sb.WriteString("  if [ \"$is_v6\" = \"1\" ]; then ping_out=$(ping -6 -c 1 -W 1 \"$host\" 2>/dev/null); else ping_out=$(ping -c 1 -W 1 \"$host\" 2>/dev/null); fi\n")
	sb.WriteString("  ping_rc=$?\n")
	sb.WriteString("  if [ \"$udp_ok\" = \"1\" ] && [ \"$ping_rc\" = \"0\" ]; then\n")
	sb.WriteString("    ms=$(printf '%s\\n' \"$ping_out\" | sed -n 's/.*time=\\([0-9.]*\\).*/\\1/p' | head -n1)\n")
	sb.WriteString("    echo \"OK $ep ${ms:-1.0}\"\n")
	sb.WriteString("  else\n")
	sb.WriteString("    echo \"FAIL $ep 0\"\n")
	sb.WriteString("  fi\n")
	sb.WriteString("}\n")

	for _, ep := range candidates {
		host, port, err := splitHostPortStrict(ep)
		if err != nil {
			return nil, fmt.Errorf("invalid probe endpoint %q: %w", ep, err)
		}
		isV6 := "0"
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			isV6 = "1"
		}
		fmt.Fprintf(&sb, "probe_one %s %s %d %s\n",
			sshclient.ShellQuote(ep),
			sshclient.ShellQuote(host),
			port,
			isV6,
		)
	}

	res, err := r.Run(ctx, sb.String())
	if err != nil {
		return nil, fmt.Errorf("probe WARP endpoints on %s: %w", r.Host(), err)
	}
	return ParseProbeOutput(res.Stdout), nil
}

// ParseProbeOutput parses probe lines ("OK <ep> <ms>" / "FAIL <ep> 0") and sorts reachable endpoints first by latency.
func ParseProbeOutput(out string) []ProbeResult {
	var results []ProbeResult
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		pr := ProbeResult{
			Endpoint:  fields[1],
			Reachable: fields[0] == "OK",
		}
		if len(fields) >= 3 {
			if ms, err := strconv.ParseFloat(fields[2], 64); err == nil {
				pr.LatencyMS = ms
			}
		}
		results = append(results, pr)
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Reachable != results[j].Reachable {
			return results[i].Reachable
		}
		return results[i].LatencyMS < results[j].LatencyMS
	})
	return results
}

func setWARPHeaders(req *http.Request, bearer string) {
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", DefaultWARPUserAgt)
	req.Header.Set("CF-Client-Version", "a-6.11-2223")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
}

func parseEndpointOrDefault(v4, host string) (string, int) {
	for _, raw := range []string{v4, host} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if h, pStr, err := net.SplitHostPort(raw); err == nil && strings.TrimSpace(h) != "" {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p >= 0 && p <= 65535 {
				if p == 0 {
					p = DefaultWARPPort
				}
				return h, p
			}
		}
		if ip := net.ParseIP(raw); ip != nil {
			return ip.String(), DefaultWARPPort
		}
	}
	return DefaultWARPHost, DefaultWARPPort
}

func splitHostPortStrict(raw string) (string, int, error) {
	h, pStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(h) == "" {
		return "", 0, errors.New("empty host")
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("invalid port %q (must be 1..65535)", pStr)
	}
	return h, p, nil
}

func normalizeAddr(addr, suffix string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if strings.Contains(addr, "/") {
		return addr
	}
	return addr + suffix
}

// safeWARPErrorSummary extracts a short, sanitized diagnostic string from a failed WARP API HTTP body,
// redacting any known secrets (token/account_id) and bounding length.
func safeWARPErrorSummary(body []byte, secrets ...string) string {
	var parsed struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Message string `json:"message"`
	}
	msg := ""
	if err := json.Unmarshal(body, &parsed); err == nil {
		if len(parsed.Errors) > 0 && strings.TrimSpace(parsed.Errors[0].Message) != "" {
			msg = fmt.Sprintf("code=%d %s", parsed.Errors[0].Code, strings.TrimSpace(parsed.Errors[0].Message))
		} else if strings.TrimSpace(parsed.Message) != "" {
			msg = strings.TrimSpace(parsed.Message)
		}
	}
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "<redacted>")
		}
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if runes := []rune(msg); len(runes) > 160 {
		msg = string(runes[:160]) + "..."
	}
	if msg == "" {
		return "empty response body"
	}
	return msg
}

// sanitizeTransportErr unwraps *url.Error (which embeds the raw request URL) and redacts any known secrets.
func sanitizeTransportErr(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		err = uerr.Err
	}
	msg := err.Error()
	redacted := msg
	for _, s := range secrets {
		if s != "" {
			redacted = strings.ReplaceAll(redacted, s, "<redacted>")
		}
	}
	if redacted != msg {
		return errors.New(redacted)
	}
	return err
}
