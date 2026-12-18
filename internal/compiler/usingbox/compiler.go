package usingbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

// Compiler compiles a server slice of network.json into a verified, deterministic
// u-sing-box (sing-box 1.14.9 + with_gvisor,with_awg) JSON configuration using
// EXCLUSIVELY "type": "awg" endpoints (never "type": "wireguard").
type Compiler struct{}

func New() *Compiler {
	return &Compiler{}
}

func (c *Compiler) Name() string {
	return state.EngineTypeUSingBox
}

// ValidateCapabilities checks u-sing-box specific invariants for a server.
func (c *Compiler) ValidateCapabilities(net *state.Network, serverID string) []validator.Issue {
	res := validator.Validate(net)
	if net == nil || serverID == "" {
		return res.Issues
	}
	srv, _ := net.FindServer(serverID)
	if srv == nil {
		return []validator.Issue{
			{
				Severity: validator.SeverityError,
				Path:     fmt.Sprintf("servers[%s]", serverID),
				Message:  fmt.Sprintf("server %q not found", serverID),
			},
		}
	}

	clientBelongsToServer := make(map[string]bool, len(net.Clients))
	for _, cl := range net.Clients {
		if cl.ServerID == serverID {
			clientBelongsToServer[cl.ID] = true
		}
	}

	srvPrefix := fmt.Sprintf("servers[%s]", serverID)
	var filtered []validator.Issue
	for _, iss := range res.Issues {
		if strings.HasPrefix(iss.Path, "servers[") {
			if iss.Path == srvPrefix || strings.HasPrefix(iss.Path, srvPrefix+".") {
				filtered = append(filtered, iss)
			}
			continue
		}
		if strings.HasPrefix(iss.Path, "clients[") {
			rest := strings.TrimPrefix(iss.Path, "clients[")
			if end := strings.IndexByte(rest, ']'); end >= 0 {
				cid := rest[:end]
				if clientBelongsToServer[cid] {
					filtered = append(filtered, iss)
				}
			}
			continue
		}
		// Keep global issues ($, schema_version, network_name, engine.type, server_link cycles).
		filtered = append(filtered, iss)
	}
	return filtered
}

type configDoc struct {
	Log       logConfig        `json:"log"`
	DNS       dnsConfig        `json:"dns"`
	Endpoints []awgEndpoint    `json:"endpoints"`
	Outbounds []directOutbound `json:"outbounds"`
	Route     routeConfig      `json:"route"`
}

type logConfig struct {
	Level     string `json:"level"`
	Timestamp bool   `json:"timestamp"`
}

type dnsConfig struct {
	Servers []dnsServer `json:"servers"`
	Final   string      `json:"final"`
}

type dnsServer struct {
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Server string `json:"server,omitempty"`
	Detour string `json:"detour,omitempty"`
}

// awgEndpoint matches u-sing-box option.AWGEndpointOptions (option/awg.go:17-58).
type awgEndpoint struct {
	Type                   string    `json:"type"`
	Tag                    string    `json:"tag"`
	Detour                 string    `json:"detour,omitempty"`
	DomainResolver         string    `json:"domain_resolver,omitempty"`
	PrivateKey             string    `json:"private_key"`
	Address                []string  `json:"address"`
	MTU                    uint32    `json:"mtu,omitempty"`
	ListenPort             uint16    `json:"listen_port,omitempty"`
	Jc                     uint16    `json:"jc,omitempty"`
	Jmin                   uint16    `json:"jmin,omitempty"`
	Jmax                   uint16    `json:"jmax,omitempty"`
	S1                     uint16    `json:"s1,omitempty"`
	S2                     uint16    `json:"s2,omitempty"`
	S3                     uint16    `json:"s3,omitempty"`
	S4                     uint16    `json:"s4,omitempty"`
	H1                     string    `json:"h1,omitempty"`
	H2                     string    `json:"h2,omitempty"`
	H3                     string    `json:"h3,omitempty"`
	H4                     string    `json:"h4,omitempty"`
	I1                     string    `json:"i1,omitempty"`
	I2                     string    `json:"i2,omitempty"`
	I3                     string    `json:"i3,omitempty"`
	I4                     string    `json:"i4,omitempty"`
	I5                     string    `json:"i5,omitempty"`
	HeaderProtectionKey    string    `json:"header_protection_key,omitempty"`
	ContentPaddingAddition string    `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         string    `json:"rekey_after_time,omitempty"`
	RekeyTimeout           string    `json:"rekey_timeout,omitempty"`
	RejectAfterTime        string    `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       string    `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   string    `json:"max_handshake_attempts,omitempty"`
	RandomTrailers         bool      `json:"random_trailers,omitempty"`
	DisableCookies         bool      `json:"disable_cookies,omitempty"`
	Peers                  []awgPeer `json:"peers,omitempty"`
}

// awgPeer matches u-sing-box option.AWGPeer (option/awg.go:60-68).
type awgPeer struct {
	Address                     string            `json:"address,omitempty"`
	Port                        uint16            `json:"port,omitempty"`
	PublicKey                   string            `json:"public_key"`
	PreSharedKey                string            `json:"pre_shared_key,omitempty"`
	AllowedIPs                  []string          `json:"allowed_ips"`
	PersistentKeepaliveInterval state.Uint16Range `json:"persistent_keepalive_interval,omitempty"`
	Reserved                    []int             `json:"reserved,omitempty"`
}

type directOutbound struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

type routeConfig struct {
	DefaultDomainResolver string      `json:"default_domain_resolver"`
	Rules                 []routeRule `json:"rules"`
	Final                 string      `json:"final"`
}

type routeRule struct {
	Inbound      []string `json:"inbound"`
	SourceIPCIDR []string `json:"source_ip_cidr,omitempty"`
	Action       string   `json:"action"`
	Outbound     string   `json:"outbound,omitempty"`
}

// CompileServer compiles the configuration for serverID into deterministic JSON bytes.
func (c *Compiler) CompileServer(net *state.Network, serverID string) ([]byte, error) {
	if err := validator.Validate(net).Err(); err != nil {
		return nil, fmt.Errorf("cannot compile invalid network state: %w", err)
	}

	srv, _ := net.FindServer(serverID)
	if srv == nil {
		return nil, fmt.Errorf("server %q not found", serverID)
	}

	doc := configDoc{
		Log: logConfig{
			Level:     "info",
			Timestamp: true,
		},
		DNS: dnsConfig{
			Servers: []dnsServer{
				{Type: "local", Tag: "dns-local"},
			},
			Final: "dns-local",
		},
		Endpoints: []awgEndpoint{},
		Outbounds: []directOutbound{
			{Type: "direct", Tag: "direct"},
		},
		Route: routeConfig{
			DefaultDomainResolver: "dns-local",
			Rules:                 []routeRule{},
			Final:                 "direct",
		},
	}

	// 1. Compile inbounds sorted deterministically by ID.
	inbounds := append([]state.Inbound(nil), srv.Inbounds...)
	sort.Slice(inbounds, func(i, j int) bool {
		return inbounds[i].ID < inbounds[j].ID
	})

	for _, inb := range inbounds {
		inbAddrs := []string{inb.Address}
		if inb.AddressV6 != "" {
			inbAddrs = append(inbAddrs, inb.AddressV6)
		}
		ep := awgEndpoint{
			Type:       "awg",
			Tag:        inb.ID,
			PrivateKey: inb.PrivateKey,
			Address:    inbAddrs,
			MTU:        uint32(inb.MTU),
			ListenPort: uint16(inb.ListenPort),
			Peers:      []awgPeer{},
		}

		if inb.ObfuscationMode == state.ObfuscationAWG31 && inb.AWG != nil {
			applyAWGServerFields(&ep, inb.AWG)
		}

		// Active end-user clients on this inbound.
		for _, cl := range net.ActiveClientsForInbound(srv.ID, inb.ID) {
			allowed := []string{cl.Address}
			if cl.AddressV6 != "" {
				allowed = append(allowed, cl.AddressV6)
			}
			ep.Peers = append(ep.Peers, awgPeer{
				PublicKey:    cl.PublicKey,
				PreSharedKey: cl.PreSharedKey,
				AllowedIPs:   allowed,
			})
		}

		// Auto-synced incoming server_link peers from other servers.
		for _, link := range net.IncomingLinksToInbound(srv.ID, inb.ID) {
			if len(link.Outbound.Address) == 0 {
				continue
			}
			ep.Peers = append(ep.Peers, awgPeer{
				PublicKey:    link.Outbound.PublicKey,
				PreSharedKey: link.Outbound.PreSharedKey,
				AllowedIPs:   append([]string(nil), link.Outbound.Address...),
			})
		}

		doc.Endpoints = append(doc.Endpoints, ep)
	}

	// 2. Compile outbounds in deterministic topological order (detour providers first).
	orderedOutbounds, err := topoSortOutbounds(srv.Outbounds)
	if err != nil {
		return nil, err
	}

	outboundsByID := make(map[string]state.Outbound, len(orderedOutbounds))
	warpDNSTag := ""
	for _, ob := range orderedOutbounds {
		outboundsByID[ob.ID] = ob
		if warpDNSTag == "" && ob.Kind == state.OutboundKindWARP && ob.Detour == "" {
			warpDNSTag = ob.ID
			dnsIP := "1.1.1.1"
			if len(net.Defaults.DNS) > 0 {
				dnsIP = net.Defaults.DNS[0]
			}
			doc.DNS.Servers = append(doc.DNS.Servers, dnsServer{
				Type:   "udp",
				Tag:    "dns-warp",
				Server: dnsIP,
				Detour: ob.ID,
			})
		}
	}

	for _, ob := range orderedOutbounds {
		domainResolver := "dns-local"
		if warpDNSTag != "" && detourChainContains(ob, warpDNSTag, outboundsByID) {
			domainResolver = "dns-warp"
		}
		ep, err := compileOutboundEndpoint(net, ob, domainResolver)
		if err != nil {
			return nil, fmt.Errorf("compile outbound %q on %q: %w", ob.ID, srv.ID, err)
		}
		doc.Endpoints = append(doc.Endpoints, ep)
	}

	// 3. Compile route rules deterministically per inbound, with catch-all reject per inbound.
	routesByInbound := make(map[string][]state.Route)
	for _, rt := range srv.Routes {
		routesByInbound[rt.InboundID] = append(routesByInbound[rt.InboundID], rt)
	}

	for _, inb := range inbounds {
		for _, rt := range routesByInbound[inb.ID] {
			cidrs := resolveRouteSourceCIDRs(net, srv.ID, inb.ID, rt)
			if len(cidrs) == 0 {
				// Never emit a route rule with empty source_ip_cidr (would match all traffic!).
				continue
			}
			doc.Route.Rules = append(doc.Route.Rules, routeRule{
				Inbound:      []string{inb.ID},
				SourceIPCIDR: cidrs,
				Action:       "route",
				Outbound:     rt.TargetOutbound,
			})
		}
		// Mandatory catch-all reject rule for this inbound to prevent unintended direct leaks.
		doc.Route.Rules = append(doc.Route.Rules, routeRule{
			Inbound: []string{inb.ID},
			Action:  "reject",
		})
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("marshal u-sing-box JSON: %w", err)
	}
	return buf.Bytes(), nil
}

func compileOutboundEndpoint(net *state.Network, ob state.Outbound, domainResolver string) (awgEndpoint, error) {
	ep := awgEndpoint{
		Type:       "awg",
		Tag:        ob.ID,
		Detour:     ob.Detour,
		PrivateKey: ob.PrivateKey,
		Address:    append([]string(nil), ob.Address...),
		MTU:        uint32(ob.MTU),
	}

	switch ob.Kind {
	case state.OutboundKindServerLink:
		targetSrv, _ := net.FindServer(ob.TargetServerID)
		if targetSrv == nil {
			return awgEndpoint{}, fmt.Errorf("target server %q not found", ob.TargetServerID)
		}
		targetInb, _ := targetSrv.FindInbound(ob.TargetInboundID)
		if targetInb == nil {
			return awgEndpoint{}, fmt.Errorf("target inbound %q not found on %q", ob.TargetInboundID, targetSrv.ID)
		}

		if ob.ObfuscationMode == state.ObfuscationAWG31 && targetInb.AWG != nil {
			applyAWGServerFields(&ep, targetInb.AWG)
			if ob.AWGClient != nil {
				applyAWGClientFields(&ep, ob.AWGClient)
			} else if targetInb.AWG.ClientDefaults != nil {
				applyAWGClientDefaults(&ep, targetInb.AWG.ClientDefaults)
			}
		} else if ob.ObfuscationMode == state.ObfuscationClientOnly && ob.AWGClient != nil {
			applyAWGClientFields(&ep, ob.AWGClient)
		}

		if isDomainHost(targetSrv.Host) {
			ep.DomainResolver = domainResolver
		}

		keepalive := ob.PersistentKeepalive
		if keepalive.IsZero() {
			keepalive = "25"
		}
		ep.Peers = []awgPeer{
			{
				Address:                     targetSrv.Host,
				Port:                        uint16(targetInb.ListenPort),
				PublicKey:                   targetInb.PublicKey,
				PreSharedKey:                ob.PreSharedKey,
				AllowedIPs:                  []string{"0.0.0.0/0", "::/0"},
				PersistentKeepaliveInterval: keepalive,
			},
		}

	default:
		if ob.Peer == nil {
			return awgEndpoint{}, fmt.Errorf("external outbound %q missing peer", ob.ID)
		}
		if ob.ObfuscationMode == state.ObfuscationAWG31 && ob.AWGServer != nil {
			applyAWGServerFields(&ep, ob.AWGServer)
		}
		if (ob.ObfuscationMode == state.ObfuscationClientOnly || ob.ObfuscationMode == state.ObfuscationAWG31) && ob.AWGClient != nil {
			applyAWGClientFields(&ep, ob.AWGClient)
		}
		if isDomainHost(ob.Peer.Address) {
			ep.DomainResolver = domainResolver
		}
		psk := ob.Peer.PreSharedKey
		if psk == "" {
			psk = ob.PreSharedKey
		}
		keepalive := ob.Peer.PersistentKeepalive
		if keepalive.IsZero() {
			keepalive = ob.PersistentKeepalive
		}
		if keepalive.IsZero() {
			keepalive = ""
		}
		ep.Peers = []awgPeer{
			{
				Address:                     ob.Peer.Address,
				Port:                        uint16(ob.Peer.Port),
				PublicKey:                   ob.Peer.PublicKey,
				PreSharedKey:                psk,
				AllowedIPs:                  append([]string(nil), ob.Peer.AllowedIPs...),
				PersistentKeepaliveInterval: keepalive,
				Reserved:                    uint8ToInts(ob.Peer.Reserved),
			},
		}
	}

	return ep, nil
}

func uint8ToInts(b []uint8) []int {
	if len(b) == 0 {
		return nil
	}
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return out
}

func applyAWGServerFields(ep *awgEndpoint, cfg *state.AWGServerConfig) {
	ep.S1 = uint16(cfg.S1)
	ep.S2 = uint16(cfg.S2)
	ep.S3 = uint16(cfg.S3)
	ep.S4 = uint16(cfg.S4)
	ep.H1 = cfg.H1
	ep.H2 = cfg.H2
	ep.H3 = cfg.H3
	ep.H4 = cfg.H4
	ep.HeaderProtectionKey = cfg.HeaderProtectionKey
	ep.RandomTrailers = cfg.RandomTrailers
	ep.DisableCookies = cfg.DisableCookies
}

func applyAWGClientFields(ep *awgEndpoint, cfg *state.AWGClientConfig) {
	ep.Jc = uint16(cfg.Jc)
	ep.Jmin = uint16(cfg.Jmin)
	ep.Jmax = uint16(cfg.Jmax)
	ep.I1 = cfg.I1
	ep.I2 = cfg.I2
	ep.I3 = cfg.I3
	ep.I4 = cfg.I4
	ep.I5 = cfg.I5
	ep.ContentPaddingAddition = cfg.ContentPaddingAddition
	ep.RekeyAfterTime = cfg.RekeyAfterTime
	ep.RekeyTimeout = cfg.RekeyTimeout
	ep.RejectAfterTime = cfg.RejectAfterTime
	ep.KeepaliveTimeout = cfg.KeepaliveTimeout
	ep.MaxHandshakeAttempts = cfg.MaxHandshakeAttempts
}

func applyAWGClientDefaults(ep *awgEndpoint, cfg *state.AWGClientDefaults) {
	applyAWGClientFields(ep, &state.AWGClientConfig{
		Jc:                     cfg.Jc,
		Jmin:                   cfg.Jmin,
		Jmax:                   cfg.Jmax,
		I1:                     cfg.I1,
		I2:                     cfg.I2,
		I3:                     cfg.I3,
		I4:                     cfg.I4,
		I5:                     cfg.I5,
		ContentPaddingAddition: cfg.ContentPaddingAddition,
		RekeyAfterTime:         cfg.RekeyAfterTime,
		RekeyTimeout:           cfg.RekeyTimeout,
		RejectAfterTime:        cfg.RejectAfterTime,
		KeepaliveTimeout:       cfg.KeepaliveTimeout,
		MaxHandshakeAttempts:   cfg.MaxHandshakeAttempts,
	})
}

func resolveRouteSourceCIDRs(net *state.Network, serverID, inboundID string, rt state.Route) []string {
	seen := make(map[string]struct{})
	var cidrs []string

	add := func(c string) {
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			cidrs = append(cidrs, c)
		}
	}

	for _, c := range rt.SourceIPCIDRs {
		add(c)
	}
	if len(rt.MatchProfiles) > 0 {
		for _, cl := range net.ActiveClientsForProfile(serverID, inboundID, rt.MatchProfiles) {
			add(cl.Address)
			if cl.AddressV6 != "" {
				add(cl.AddressV6)
			}
		}
	}

	sort.Strings(cidrs)
	return cidrs
}

// topoSortOutbounds returns outbounds ordered so any detour target appears
// strictly before outbounds depending on it, with alphabetical tie-breaking.
func topoSortOutbounds(outbounds []state.Outbound) ([]state.Outbound, error) {
	byID := make(map[string]state.Outbound, len(outbounds))
	inDegree := make(map[string]int, len(outbounds))
	children := make(map[string][]string, len(outbounds))

	for _, ob := range outbounds {
		byID[ob.ID] = ob
		inDegree[ob.ID] = 0
	}
	for _, ob := range outbounds {
		if ob.Detour != "" {
			inDegree[ob.ID]++
			children[ob.Detour] = append(children[ob.Detour], ob.ID)
		}
	}

	var ready []string
	for id, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, id)
		}
	}
	sort.Strings(ready)

	result := make([]state.Outbound, 0, len(outbounds))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		result = append(result, byID[cur])

		nexts := children[cur]
		sort.Strings(nexts)
		for _, nxt := range nexts {
			inDegree[nxt]--
			if inDegree[nxt] == 0 {
				ready = append(ready, nxt)
			}
		}
		sort.Strings(ready)
	}

	if len(result) != len(outbounds) {
		return nil, fmt.Errorf("detour dependency cycle detected during compilation")
	}
	return result, nil
}

func isDomainHost(host string) bool {
	if host == "" {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}

func detourChainContains(ob state.Outbound, targetTag string, outboundsByID map[string]state.Outbound) bool {
	seen := make(map[string]bool)
	cur := ob.Detour
	for cur != "" {
		if cur == targetTag {
			return true
		}
		if seen[cur] {
			return false
		}
		seen[cur] = true
		next, ok := outboundsByID[cur]
		if !ok {
			return false
		}
		cur = next.Detour
	}
	return false
}
