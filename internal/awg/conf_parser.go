package awg

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

// ParsedConf represents a parsed WireGuard or AmneziaWG .conf file
// (Cloudflare WARP / wgcf, Proton VPN, Amnezia Premium, or custom).
type ParsedConf struct {
	PrivateKey          string
	Addresses           []string
	DNS                 []string
	MTU                 int
	PeerPublicKey       string
	PeerPreSharedKey    string
	PeerAddress         string
	PeerPort            int
	PeerAllowedIPs      []string
	PersistentKeepalive state.Uint16Range
	Reserved            []uint8
	ClientID            string

	// Optional AWG fields if present in the imported .conf.
	AWGClient *state.AWGClientConfig
	AWGServer *state.AWGServerConfig
}

// ParseConf parses a WireGuard or AmneziaWG INI .conf payload.
func ParseConf(content string) (*ParsedConf, error) {
	out := &ParsedConf{}
	var section string

	var clientCfg state.AWGClientConfig
	var serverCfg state.AWGServerConfig
	hasClientAWG := false
	hasServerAWG := false
	peerSections := 0

	scanner := bufio.NewScanner(strings.NewReader(content))
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				peerSections++
				if peerSections > 1 {
					return nil, fmt.Errorf("line %d: multiple [Peer] sections are not supported", lineNum)
				}
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNum)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		// Strip inline comments only if preceded by whitespace and not inside a CPS tag.
		if !strings.HasPrefix(val, "<") {
			if idx := strings.Index(val, " #"); idx >= 0 {
				val = strings.TrimSpace(val[:idx])
			}
		}

		lkey := strings.ToLower(key)
		switch section {
		case "interface":
			switch lkey {
			case "privatekey":
				out.PrivateKey = val
			case "address":
				for _, part := range splitCSV(val) {
					out.Addresses = append(out.Addresses, ensureCIDR(part))
				}
			case "dns":
				out.DNS = append(out.DNS, splitCSV(val)...)
			case "mtu":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid MTU %q: %w", lineNum, val, err)
				}
				out.MTU = v
			case "reserved":
				res, err := parseReservedField(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Reserved %q: %w", lineNum, val, err)
				}
				out.Reserved = res
			case "clientid":
				out.ClientID = val
				res, err := crypto.DecodeWARPClientID(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid ClientID %q: %w", lineNum, val, err)
				}
				out.Reserved = res
			case "jc":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Jc: %w", lineNum, err)
				}
				clientCfg.Jc = v
				if v != 0 {
					hasClientAWG = true
				}
			case "jmin":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Jmin: %w", lineNum, err)
				}
				clientCfg.Jmin = v
				if v != 0 {
					hasClientAWG = true
				}
			case "jmax":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Jmax: %w", lineNum, err)
				}
				clientCfg.Jmax = v
				if v != 0 {
					hasClientAWG = true
				}
			case "i1":
				clientCfg.I1 = val
				if val != "" {
					hasClientAWG = true
				}
			case "i2":
				clientCfg.I2 = val
				if val != "" {
					hasClientAWG = true
				}
			case "i3":
				clientCfg.I3 = val
				if val != "" {
					hasClientAWG = true
				}
			case "i4":
				clientCfg.I4 = val
				if val != "" {
					hasClientAWG = true
				}
			case "i5":
				clientCfg.I5 = val
				if val != "" {
					hasClientAWG = true
				}
			case "contentpaddingaddition":
				clientCfg.ContentPaddingAddition = val
				if val != "" {
					hasClientAWG = true
				}
			case "rekeyaftertime":
				clientCfg.RekeyAfterTime = val
				if val != "" {
					hasClientAWG = true
				}
			case "rekeytimeout":
				clientCfg.RekeyTimeout = val
				if val != "" {
					hasClientAWG = true
				}
			case "rejectaftertime":
				clientCfg.RejectAfterTime = val
				if val != "" {
					hasClientAWG = true
				}
			case "keepalivetimeout":
				clientCfg.KeepaliveTimeout = val
				if val != "" {
					hasClientAWG = true
				}
			case "maxhandshakeattempts":
				clientCfg.MaxHandshakeAttempts = val
				if val != "" {
					hasClientAWG = true
				}
			case "s1":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid S1: %w", lineNum, err)
				}
				serverCfg.S1 = v
				if v != 0 {
					hasServerAWG = true
				}
			case "s2":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid S2: %w", lineNum, err)
				}
				serverCfg.S2 = v
				if v != 0 {
					hasServerAWG = true
				}
			case "s3":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid S3: %w", lineNum, err)
				}
				serverCfg.S3 = v
				if v != 0 {
					hasServerAWG = true
				}
			case "s4":
				v, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid S4: %w", lineNum, err)
				}
				serverCfg.S4 = v
				if v != 0 {
					hasServerAWG = true
				}
			case "h1":
				serverCfg.H1 = val
				if val != "" {
					hasServerAWG = true
				}
			case "h2":
				serverCfg.H2 = val
				if val != "" {
					hasServerAWG = true
				}
			case "h3":
				serverCfg.H3 = val
				if val != "" {
					hasServerAWG = true
				}
			case "h4":
				serverCfg.H4 = val
				if val != "" {
					hasServerAWG = true
				}
			case "headerprotectionkey":
				serverCfg.HeaderProtectionKey = val
				if val != "" {
					hasServerAWG = true
				}
			case "randomtrailers":
				b, err := parseAWGBool(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid RandomTrailers %q: %w", lineNum, val, err)
				}
				serverCfg.RandomTrailers = b
				if b {
					hasServerAWG = true
				}
			case "disablecookies":
				b, err := parseAWGBool(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid DisableCookies %q: %w", lineNum, val, err)
				}
				serverCfg.DisableCookies = b
				if b {
					hasServerAWG = true
				}
			}

		case "peer":
			switch lkey {
			case "publickey":
				out.PeerPublicKey = val
			case "presharedkey":
				out.PeerPreSharedKey = val
			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Endpoint %q: %w", lineNum, val, err)
				}
				p, err := strconv.Atoi(portStr)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Endpoint port %q: %w", lineNum, portStr, err)
				}
				out.PeerAddress = host
				out.PeerPort = p
			case "allowedips":
				for _, part := range splitCSV(val) {
					out.PeerAllowedIPs = append(out.PeerAllowedIPs, ensureCIDR(part))
				}
			case "persistentkeepalive":
				if err := validator.ValidateUint16Range(val, false); err != nil {
					return nil, fmt.Errorf("line %d: invalid PersistentKeepalive %q: %w", lineNum, val, err)
				}
				norm := strings.TrimSpace(val)
				if lo, hi, ok := strings.Cut(norm, "-"); ok {
					norm = strings.TrimSpace(lo) + "-" + strings.TrimSpace(hi)
				}
				if norm == "0" || norm == "0-0" {
					out.PersistentKeepalive = ""
				} else {
					out.PersistentKeepalive = state.Uint16Range(norm)
				}
			case "reserved":
				res, err := parseReservedField(val)
				if err != nil {
					return nil, fmt.Errorf("line %d: invalid Reserved %q: %w", lineNum, val, err)
				}
				out.Reserved = res
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan conf: %w", err)
	}

	if out.PrivateKey == "" {
		return nil, errors.New("missing [Interface] PrivateKey")
	}
	if len(out.Addresses) == 0 {
		return nil, errors.New("missing [Interface] Address")
	}
	if out.PeerPublicKey == "" {
		return nil, errors.New("missing [Peer] PublicKey")
	}
	if out.PeerAddress == "" || out.PeerPort == 0 {
		return nil, errors.New("missing or invalid [Peer] Endpoint")
	}
	if len(out.PeerAllowedIPs) == 0 {
		out.PeerAllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	if hasClientAWG {
		out.AWGClient = &clientCfg
	}
	if hasServerAWG {
		out.AWGServer = &serverCfg
	}
	return out, nil
}

// ImportOptions customizes converting a ParsedConf into a state.Outbound.
type ImportOptions struct {
	ID               string
	Kind             state.OutboundKind
	Detour           string
	Obfuscate        bool
	EndpointOverride string
	MTUOverride      int
	ReservedOverride []uint8
}

// ToOutbound converts a ParsedConf into a validated state.Outbound struct.
func (p *ParsedConf) ToOutbound(opts ImportOptions) (*state.Outbound, error) {
	pubKey, err := crypto.PublicKeyFromPrivate(p.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("derive public key from imported PrivateKey: %w", err)
	}

	peerAddr := p.PeerAddress
	peerPort := p.PeerPort
	if opts.EndpointOverride != "" {
		h, ps, err := net.SplitHostPort(opts.EndpointOverride)
		if err != nil {
			return nil, fmt.Errorf("invalid endpoint override %q: %w", opts.EndpointOverride, err)
		}
		pn, err := strconv.Atoi(ps)
		if err != nil {
			return nil, fmt.Errorf("invalid endpoint override port %q: %w", ps, err)
		}
		peerAddr = h
		peerPort = pn
	}

	mtu := p.MTU
	if opts.MTUOverride > 0 {
		mtu = opts.MTUOverride
	}
	if mtu == 0 {
		mtu = 1280
	}

	keepalive := p.PersistentKeepalive
	if keepalive.IsZero() {
		keepalive = "25"
	}

	reserved := p.Reserved
	if len(opts.ReservedOverride) > 0 {
		reserved = opts.ReservedOverride
	}

	mode := state.ObfuscationPlain
	awgClient := p.AWGClient
	awgServer := p.AWGServer

	if awgServer != nil {
		mode = state.ObfuscationAWG31
		if opts.Obfuscate && awgClient == nil {
			awgClient = ClientOnlyObfuscationPreset()
		}
	} else if awgClient != nil {
		mode = state.ObfuscationClientOnly
	} else if opts.Obfuscate {
		mode = state.ObfuscationClientOnly
		awgClient = ClientOnlyObfuscationPreset()
	}

	ob := &state.Outbound{
		ID:              opts.ID,
		Kind:            opts.Kind,
		ObfuscationMode: mode,
		Detour:          opts.Detour,
		MTU:             mtu,
		PrivateKey:      p.PrivateKey,
		PublicKey:       pubKey,
		Address:         append([]string(nil), p.Addresses...),
		Peer: &state.OutboundPeer{
			Address:             peerAddr,
			Port:                peerPort,
			PublicKey:           p.PeerPublicKey,
			PreSharedKey:        p.PeerPreSharedKey,
			AllowedIPs:          append([]string(nil), p.PeerAllowedIPs...),
			PersistentKeepalive: keepalive,
			Reserved:            reserved,
		},
		AWGClient: awgClient,
		AWGServer: awgServer,
	}

	return ob, nil
}

func splitCSV(s string) []string {
	var res []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			res = append(res, p)
		}
	}
	return res
}

func ensureCIDR(addr string) string {
	if strings.Contains(addr, "/") {
		return addr
	}
	if strings.Contains(addr, ":") {
		return addr + "/128"
	}
	return addr + "/32"
}

func parseAWGBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "true", "1", "yes":
		return true, nil
	case "off", "false", "0", "no":
		return false, nil
	default:
		return false, fmt.Errorf("expected on/off or true/false, got %q", s)
	}
}

func parseReservedField(s string) ([]uint8, error) {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	if strings.Contains(trimmed, ",") {
		parts := splitCSV(trimmed)
		if len(parts) != 3 {
			return nil, fmt.Errorf("expected 3 bytes in Reserved, got %d", len(parts))
		}
		out := make([]uint8, 3)
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 10, 8)
			if err != nil {
				return nil, fmt.Errorf("invalid byte %q: %w", p, err)
			}
			out[i] = uint8(v)
		}
		return out, nil
	}
	return crypto.DecodeWARPClientID(trimmed)
}
