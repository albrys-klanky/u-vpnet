package validator

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"

	// WireGuard / u-wireguard-go packet size constants matching u-sing-box
	// transport/awg/endpoint.go:171-192 (device/constants.go & device/noise-protocol.go).
	wgMaxMessageSize             = (1 << 16) - 1 // 65535 (device.MaxSegmentSize)
	wgEncapsulatingTransportSize = 8             // device.MessageEncapsulatingTransportSize
	wgMessageInitiationSize      = 148           // device.MessageInitiationSize
	wgMessageResponseSize        = 92            // device.MessageResponseSize
	wgMessageCookieReplySize     = 64            // device.MessageCookieReplySize

	MaxAWGS1   = wgMaxMessageSize - wgEncapsulatingTransportSize - wgMessageInitiationSize  // 65379
	MaxAWGS2   = wgMaxMessageSize - wgEncapsulatingTransportSize - wgMessageResponseSize    // 65435
	MaxAWGS3   = wgMaxMessageSize - wgEncapsulatingTransportSize - wgMessageCookieReplySize // 65463
	MaxAWGS4   = 1280                                                                       // transport packet padding cap
	MaxAWGJmax = wgMaxMessageSize - wgEncapsulatingTransportSize                            // 65527

	// WireGuardBaseOverhead is the IPv4 + UDP + WireGuard transport overhead per tunnel hop (20 + 8 + 32).
	WireGuardBaseOverhead = 60
	// MinSupportedMTU is the RFC 791 IPv4 minimum MTU, allowing deep 3-4 hop AWG chains.
	MinSupportedMTU = 576
)

// AWGTransportExtra returns the per-data-packet byte overhead added by AWG 3.1
// (S4 transport prefix + upper bound of ContentPaddingAddition).
func AWGTransportExtra(mode state.ObfuscationMode, srvCfg *state.AWGServerConfig, cliCfg *state.AWGClientConfig, cliDefaults *state.AWGClientDefaults) int {
	extra := 0
	if mode == state.ObfuscationAWG31 && srvCfg != nil && srvCfg.S4 > 0 {
		extra += srvCfg.S4
	}
	cpa := ""
	if cliCfg != nil && strings.TrimSpace(cliCfg.ContentPaddingAddition) != "" {
		cpa = cliCfg.ContentPaddingAddition
	} else if mode == state.ObfuscationAWG31 && cliDefaults != nil && strings.TrimSpace(cliDefaults.ContentPaddingAddition) != "" {
		cpa = cliDefaults.ContentPaddingAddition
	} else if mode == state.ObfuscationAWG31 && srvCfg != nil && srvCfg.ClientDefaults != nil && strings.TrimSpace(srvCfg.ClientDefaults.ContentPaddingAddition) != "" {
		cpa = srvCfg.ClientDefaults.ContentPaddingAddition
	}
	if cpa != "" {
		if _, hi, err := ParseUint16RangeBounds(cpa, false); err == nil {
			extra += int(hi)
		}
	}
	return extra
}

// AWGHopOverhead returns the total per-hop encapsulation overhead in bytes (WireGuard base + AWG S4 + CPA max).
func AWGHopOverhead(mode state.ObfuscationMode, srvCfg *state.AWGServerConfig, cliCfg *state.AWGClientConfig, cliDefaults *state.AWGClientDefaults) int {
	return WireGuardBaseOverhead + AWGTransportExtra(mode, srvCfg, cliCfg, cliDefaults)
}

type Issue struct {
	Severity Severity `json:"severity"`
	Path     string   `json:"path"`
	Message  string   `json:"message"`
}

func (i Issue) String() string {
	return fmt.Sprintf("[%s] %s: %s", strings.ToUpper(string(i.Severity)), i.Path, i.Message)
}

type Result struct {
	Issues []Issue `json:"issues"`
}

func (r *Result) addError(path, format string, args ...any) {
	r.Issues = append(r.Issues, Issue{
		Severity: SeverityError,
		Path:     path,
		Message:  fmt.Sprintf(format, args...),
	})
}

func (r *Result) addWarning(path, format string, args ...any) {
	r.Issues = append(r.Issues, Issue{
		Severity: SeverityWarning,
		Path:     path,
		Message:  fmt.Sprintf(format, args...),
	})
}

func (r *Result) HasErrors() bool {
	for _, iss := range r.Issues {
		if iss.Severity == SeverityError {
			return true
		}
	}
	return false
}

func (r *Result) Errors() []Issue {
	var out []Issue
	for _, iss := range r.Issues {
		if iss.Severity == SeverityError {
			out = append(out, iss)
		}
	}
	return out
}

func (r *Result) Warnings() []Issue {
	var out []Issue
	for _, iss := range r.Issues {
		if iss.Severity == SeverityWarning {
			out = append(out, iss)
		}
	}
	return out
}

func (r *Result) Err() error {
	errs := r.Errors()
	if len(errs) == 0 {
		return nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d validation error(s):", len(errs))
	for _, e := range errs {
		sb.WriteString("\n  - ")
		sb.WriteString(e.String())
	}
	return fmt.Errorf("%s", sb.String())
}

var (
	validIDRe       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validSSHUserRe  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$`)
	validHostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.?$`)
)

// IsValidID validates an entity identifier against the strict safe allowlist
// (leading ASCII alphanumeric, followed by alphanumeric/./_/-, max 64 chars, no "..").
func IsValidID(id string) bool {
	return validIDRe.MatchString(id) && !strings.Contains(id, "..")
}

func isValidID(id string) bool {
	return IsValidID(id)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidHostOrIP(host string) bool {
	if host == "" || len(host) > 253 || strings.TrimSpace(host) != host {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	if !validHostnameRe.MatchString(host) {
		return false
	}
	trimmed := strings.TrimSuffix(host, ".")
	lastLabel := trimmed
	if idx := strings.LastIndexByte(trimmed, '.'); idx >= 0 {
		lastLabel = trimmed[idx+1:]
	}
	return !isAllDigits(lastLabel)
}

var reservedTags = map[string]bool{
	"direct": true,
	"block":  true,
	"reject": true,
}

// Validate checks all network, cryptographic, AWG 3.1, routing, IPAM, and cascade MTU invariants.
func Validate(net *state.Network) *Result {
	res := &Result{}
	if net == nil {
		res.addError("$", "network state is nil")
		return res
	}

	if net.SchemaVersion != state.SchemaVersion {
		res.addError("schema_version", "unsupported schema_version %d (expected %d)", net.SchemaVersion, state.SchemaVersion)
	}
	if strings.TrimSpace(net.NetworkName) == "" {
		res.addError("network_name", "network_name must not be empty")
	}
	if net.Engine.Type != state.EngineTypeUSingBox {
		res.addError("engine.type", "unsupported engine type %q (supported: %q)", net.Engine.Type, state.EngineTypeUSingBox)
	}

	// Global uniqueness trackers.
	serverByID := make(map[string]*state.Server, len(net.Servers))
	privateKeys := make(map[string]string)                   // privKey -> path
	warpAccounts := make(map[string]string)                  // account_id -> server/outbound path
	inboundUsedIPs := make(map[string]map[netip.Addr]string) // "serverID/inboundID" -> addr -> ownerPath

	recordPrivKey := func(path, priv, pub string) {
		if err := crypto.ValidateKey32(priv); err != nil {
			res.addError(path+".private_key", "invalid private key: %v", err)
			return
		}
		if err := crypto.ValidateKey32(pub); err != nil {
			res.addError(path+".public_key", "invalid public key: %v", err)
			return
		}
		derived, err := crypto.PublicKeyFromPrivate(priv)
		if err != nil {
			res.addError(path+".private_key", "derive public key: %v", err)
		} else if derived != pub {
			res.addError(path+".public_key", "public_key does not match private_key")
		}
		if prev, exists := privateKeys[priv]; exists {
			res.addError(path+".private_key", "duplicate private key also used by %s", prev)
		} else {
			privateKeys[priv] = path
		}
	}

	// Pass 1: validate servers, inbounds, outbounds locally.
	for si := range net.Servers {
		srv := &net.Servers[si]
		sPath := fmt.Sprintf("servers[%s]", srv.ID)

		if !isValidID(srv.ID) {
			res.addError(sPath+".id", "invalid server id %q", srv.ID)
		}
		if _, dup := serverByID[srv.ID]; dup {
			res.addError(sPath+".id", "duplicate server id %q", srv.ID)
		} else {
			serverByID[srv.ID] = srv
		}

		if !isValidHostOrIP(srv.Host) {
			res.addError(sPath+".host", "host %q must be a valid IP address or DNS hostname", srv.Host)
		}
		validateSSH(res, sPath+".ssh", srv.SSH)

		endpointTags := make(map[string]string)
		usedPorts := make(map[int]string)
		type inboundSubnetEntry struct {
			prefix netip.Prefix
			path   string
		}
		var inboundSubnets []inboundSubnetEntry
		var inboundSubnetsV6 []inboundSubnetEntry

		// Inbounds.
		for ii := range srv.Inbounds {
			inb := &srv.Inbounds[ii]
			iPath := fmt.Sprintf("%s.inbounds[%s]", sPath, inb.ID)

			if !isValidID(inb.ID) {
				res.addError(iPath+".id", "invalid inbound id %q", inb.ID)
			}
			if reservedTags[inb.ID] {
				res.addError(iPath+".id", "inbound id %q is reserved", inb.ID)
			}
			if prev, dup := endpointTags[inb.ID]; dup {
				res.addError(iPath+".id", "duplicate endpoint tag %q (already used by %s)", inb.ID, prev)
			} else {
				endpointTags[inb.ID] = iPath
			}

			if inb.ListenPort < 1 || inb.ListenPort > 65535 {
				res.addError(iPath+".listen_port", "listen_port must be in 1..65535, got %d", inb.ListenPort)
			} else if prev, dup := usedPorts[inb.ListenPort]; dup {
				res.addError(iPath+".listen_port", "UDP port %d already used by %s", inb.ListenPort, prev)
			} else {
				usedPorts[inb.ListenPort] = iPath
			}

			subnetPrefix, err := netip.ParsePrefix(inb.Subnet)
			if err != nil || !subnetPrefix.Addr().Is4() {
				res.addError(iPath+".subnet", "subnet %q must be a valid IPv4 CIDR", inb.Subnet)
			} else {
				for _, prev := range inboundSubnets {
					if subnetPrefix.Overlaps(prev.prefix) {
						res.addError(iPath+".subnet", "subnet %s overlaps with %s (%s)", inb.Subnet, prev.path, prev.prefix.String())
					}
				}
				inboundSubnets = append(inboundSubnets, inboundSubnetEntry{prefix: subnetPrefix, path: iPath})
			}
			addrPrefix, err := netip.ParsePrefix(inb.Address)
			if err != nil || !addrPrefix.Addr().Is4() {
				res.addError(iPath+".address", "address %q must be a valid IPv4 CIDR", inb.Address)
			} else if subnetPrefix.IsValid() {
				if !subnetPrefix.Contains(addrPrefix.Addr()) {
					res.addError(iPath+".address", "address %s is outside subnet %s", inb.Address, inb.Subnet)
				} else if reason := ipv4NetworkOrBroadcastReason(subnetPrefix, addrPrefix.Addr()); reason != "" {
					res.addError(iPath+".address", "address %s is the %s address of subnet %s", inb.Address, reason, inb.Subnet)
				}
				key := srv.ID + "/" + inb.ID
				if inboundUsedIPs[key] == nil {
					inboundUsedIPs[key] = make(map[netip.Addr]string)
				}
				inboundUsedIPs[key][addrPrefix.Addr()] = iPath
			}

			// Optional dual-stack IPv6 subnet & address.
			if strings.TrimSpace(inb.SubnetV6) != "" {
				subnetV6, err := netip.ParsePrefix(inb.SubnetV6)
				if err != nil || !subnetV6.Addr().Is6() || subnetV6.Addr().Is4In6() {
					res.addError(iPath+".subnet_v6", "subnet_v6 %q must be a valid IPv6 CIDR", inb.SubnetV6)
				} else if subnetV6.Bits() > 126 {
					res.addError(iPath+".subnet_v6", "subnet_v6 %q is too small (must be /126 or larger)", inb.SubnetV6)
				} else {
					for _, prev := range inboundSubnetsV6 {
						if subnetV6.Overlaps(prev.prefix) {
							res.addError(iPath+".subnet_v6", "subnet_v6 %s overlaps with %s (%s)", inb.SubnetV6, prev.path, prev.prefix.String())
						}
					}
					inboundSubnetsV6 = append(inboundSubnetsV6, inboundSubnetEntry{prefix: subnetV6, path: iPath})
				}
				if strings.TrimSpace(inb.AddressV6) == "" {
					res.addError(iPath+".address_v6", "address_v6 is required when subnet_v6 is set")
				} else {
					addrV6, err := netip.ParsePrefix(inb.AddressV6)
					if err != nil || !addrV6.Addr().Is6() || addrV6.Addr().Is4In6() {
						res.addError(iPath+".address_v6", "address_v6 %q must be a valid IPv6 CIDR", inb.AddressV6)
					} else if subnetV6.IsValid() && subnetV6.Addr().Is6() && !subnetV6.Addr().Is4In6() {
						if !subnetV6.Contains(addrV6.Addr()) {
							res.addError(iPath+".address_v6", "address_v6 %s is outside subnet_v6 %s", inb.AddressV6, inb.SubnetV6)
						} else if addrV6.Addr() == subnetV6.Masked().Addr() {
							res.addError(iPath+".address_v6", "address_v6 %s is the subnet router anycast address of %s", inb.AddressV6, inb.SubnetV6)
						}
						key := srv.ID + "/" + inb.ID
						if inboundUsedIPs[key] == nil {
							inboundUsedIPs[key] = make(map[netip.Addr]string)
						}
						inboundUsedIPs[key][addrV6.Addr()] = iPath
					}
				}
			} else if strings.TrimSpace(inb.AddressV6) != "" {
				res.addError(iPath+".address_v6", "address_v6 requires subnet_v6 to be configured")
			}

			if inb.MTU < MinSupportedMTU || inb.MTU > 1500 {
				res.addError(iPath+".mtu", "mtu %d out of supported range %d..1500", inb.MTU, MinSupportedMTU)
			}

			recordPrivKey(iPath, inb.PrivateKey, inb.PublicKey)

			switch inb.ObfuscationMode {
			case state.ObfuscationAWG31:
				if inb.AWG == nil {
					res.addError(iPath+".awg", "obfuscation_mode=awg31 requires awg configuration")
				} else {
					validateAWGServerConfig(res, iPath+".awg", inb.AWG)
				}
			case state.ObfuscationPlain:
				if inb.AWG != nil {
					res.addError(iPath+".awg", "obfuscation_mode=plain must not set awg server obfuscation fields")
				}
			default:
				res.addError(iPath+".obfuscation_mode", "invalid inbound obfuscation_mode %q (allowed: awg31, plain)", inb.ObfuscationMode)
			}
		}

		// Outbounds.
		outboundByID := make(map[string]*state.Outbound, len(srv.Outbounds))
		for oi := range srv.Outbounds {
			ob := &srv.Outbounds[oi]
			oPath := fmt.Sprintf("%s.outbounds[%s]", sPath, ob.ID)

			if !isValidID(ob.ID) {
				res.addError(oPath+".id", "invalid outbound id %q", ob.ID)
			}
			if reservedTags[ob.ID] {
				res.addError(oPath+".id", "outbound id %q is reserved", ob.ID)
			}
			if prev, dup := endpointTags[ob.ID]; dup {
				res.addError(oPath+".id", "duplicate endpoint tag %q (already used by %s)", ob.ID, prev)
			} else {
				endpointTags[ob.ID] = oPath
			}
			outboundByID[ob.ID] = ob

			if ob.MTU < MinSupportedMTU || ob.MTU > 1500 {
				res.addError(oPath+".mtu", "mtu %d out of supported range %d..1500", ob.MTU, MinSupportedMTU)
			}

			if err := ValidateUint16Range(string(ob.PersistentKeepalive), false); err != nil {
				res.addError(oPath+".persistent_keepalive", "invalid persistent_keepalive: %v", err)
			}

			recordPrivKey(oPath, ob.PrivateKey, ob.PublicKey)

			if ob.PreSharedKey != "" {
				if err := crypto.ValidateKey32(ob.PreSharedKey); err != nil {
					res.addError(oPath+".pre_shared_key", "invalid pre_shared_key: %v", err)
				}
			}

			if len(ob.Address) == 0 {
				res.addError(oPath+".address", "at least one interface address CIDR is required")
			}
			for ai, a := range ob.Address {
				if _, err := netip.ParsePrefix(a); err != nil {
					res.addError(fmt.Sprintf("%s.address[%d]", oPath, ai), "invalid CIDR %q: %v", a, err)
				}
			}

			switch ob.Kind {
			case state.OutboundKindWARP, state.OutboundKindProton, state.OutboundKindAmnezia, state.OutboundKindCustom:
				validateExternalOutbound(res, oPath, ob, warpAccounts)
			case state.OutboundKindServerLink:
				if ob.TargetServerID == "" {
					res.addError(oPath+".target_server_id", "server_link requires target_server_id")
				}
				if ob.TargetInboundID == "" {
					res.addError(oPath+".target_inbound_id", "server_link requires target_inbound_id")
				}
				if ob.TargetServerID == srv.ID {
					res.addError(oPath+".target_server_id", "server_link cannot point to the same server %q", srv.ID)
				}
				if ob.AWGServer != nil {
					res.addError(oPath+".awg_server", "server_link must not set awg_server (server-side AWG parameters are inherited from target inbound)")
				}
				switch ob.ObfuscationMode {
				case state.ObfuscationPlain, state.ObfuscationAWG31:
					if ob.AWGClient != nil {
						validateAWGClientConfig(res, oPath+".awg_client", ob.AWGClient)
					}
				case state.ObfuscationClientOnly:
					if ob.AWGClient == nil {
						res.addError(oPath+".awg_client", "client_only server_link requires awg_client obfuscation parameters (jc/jmin/jmax/i1..i5)")
					} else {
						validateAWGClientConfig(res, oPath+".awg_client", ob.AWGClient)
					}
				default:
					res.addError(oPath+".obfuscation_mode", "invalid obfuscation_mode %q (allowed: awg31, client_only, plain)", ob.ObfuscationMode)
				}
			default:
				res.addError(oPath+".kind", "invalid outbound kind %q", ob.Kind)
			}
		}

		// Validate detour references, detour cycles, and detour MTU cascade on this server.
		for oi := range srv.Outbounds {
			ob := &srv.Outbounds[oi]
			oPath := fmt.Sprintf("%s.outbounds[%s]", sPath, ob.ID)
			if ob.Detour == "" {
				continue
			}
			if ob.Detour == ob.ID {
				res.addError(oPath+".detour", "outbound cannot detour through itself")
				continue
			}
			parent, exists := outboundByID[ob.Detour]
			if !exists {
				res.addError(oPath+".detour", "detour target %q does not exist among outbounds on server %q", ob.Detour, srv.ID)
				continue
			}
			if ob.MTU >= parent.MTU {
				res.addError(oPath+".mtu", "cascade MTU violation: outbound MTU %d must be strictly less than parent detour %q MTU %d", ob.MTU, parent.ID, parent.MTU)
			} else {
				var srvAWG *state.AWGServerConfig
				if ob.Kind == state.OutboundKindServerLink {
					if tSrv, _ := net.FindServer(ob.TargetServerID); tSrv != nil {
						if tInb, _ := tSrv.FindInbound(ob.TargetInboundID); tInb != nil {
							srvAWG = tInb.AWG
						}
					}
				} else {
					srvAWG = ob.AWGServer
				}
				overhead := AWGHopOverhead(ob.ObfuscationMode, srvAWG, ob.AWGClient, nil)
				if headroom := parent.MTU - ob.MTU; headroom < overhead {
					res.addWarning(oPath+".mtu", "outbound MTU %d leaves only %d bytes below parent detour %q MTU %d (recommended >= %d bytes for WireGuard/AWG overhead)", ob.MTU, headroom, parent.ID, parent.MTU, overhead)
				}
			}
		}
		detectDetourCycles(res, sPath, outboundByID)

		// Validate routes on this server.
		routeIDs := make(map[string]bool)
		inboundProfiles := make(map[string]map[string]string) // inboundID -> profile -> routeID
		for ri := range srv.Routes {
			rt := &srv.Routes[ri]
			rPath := fmt.Sprintf("%s.routes[%s]", sPath, rt.ID)
			if !isValidID(rt.ID) {
				res.addError(rPath+".id", "invalid route id %q", rt.ID)
			}
			if routeIDs[rt.ID] {
				res.addError(rPath+".id", "duplicate route id %q", rt.ID)
			}
			routeIDs[rt.ID] = true

			if inb, _ := srv.FindInbound(rt.InboundID); inb == nil {
				res.addError(rPath+".inbound_id", "inbound %q not found on server %q", rt.InboundID, srv.ID)
			}
			if rt.TargetOutbound != "direct" {
				if _, ok := outboundByID[rt.TargetOutbound]; !ok {
					res.addError(rPath+".target_outbound", "outbound %q not found on server %q", rt.TargetOutbound, srv.ID)
				}
			}
			if len(rt.MatchProfiles) == 0 && len(rt.SourceIPCIDRs) == 0 {
				res.addError(rPath, "route must define at least one match_profiles entry or source_ip_cidrs entry")
			}
			for ci, cidr := range rt.SourceIPCIDRs {
				if _, err := netip.ParsePrefix(cidr); err != nil {
					res.addError(fmt.Sprintf("%s.source_ip_cidrs[%d]", rPath, ci), "invalid CIDR %q: %v", cidr, err)
				}
			}
			if inboundProfiles[rt.InboundID] == nil {
				inboundProfiles[rt.InboundID] = make(map[string]string)
			}
			for _, prof := range rt.MatchProfiles {
				if prev, dup := inboundProfiles[rt.InboundID][prof]; dup {
					res.addError(rPath+".match_profiles", "profile %q on inbound %q already routed by %q", prof, rt.InboundID, prev)
				} else {
					inboundProfiles[rt.InboundID][prof] = rt.ID
				}
			}
		}
	}

	// Pass 2: cross-server ProxyJump validation, server_link validation, and cycle detection.
	for si := range net.Servers {
		srv := &net.Servers[si]
		sPath := fmt.Sprintf("servers[%s]", srv.ID)

		if srv.SSH.ProxyJump != "" {
			if srv.SSH.ProxyJump == srv.ID {
				res.addError(sPath+".ssh.proxy_jump", "ssh.proxy_jump cannot reference the same server %q", srv.ID)
			} else if _, exists := serverByID[srv.SSH.ProxyJump]; !exists {
				res.addError(sPath+".ssh.proxy_jump", "ssh.proxy_jump target server %q not found", srv.SSH.ProxyJump)
			}
		}

		for oi := range srv.Outbounds {
			ob := &srv.Outbounds[oi]
			if ob.Kind != state.OutboundKindServerLink {
				continue
			}
			oPath := fmt.Sprintf("%s.outbounds[%s]", sPath, ob.ID)
			targetSrv := serverByID[ob.TargetServerID]
			if targetSrv == nil {
				res.addError(oPath+".target_server_id", "target server %q not found", ob.TargetServerID)
				continue
			}
			targetInb, _ := targetSrv.FindInbound(ob.TargetInboundID)
			if targetInb == nil {
				res.addError(oPath+".target_inbound_id", "target inbound %q not found on server %q", ob.TargetInboundID, targetSrv.ID)
				continue
			}

			// Mode compatibility with target inbound.
			if targetInb.ObfuscationMode == state.ObfuscationAWG31 && ob.ObfuscationMode != state.ObfuscationAWG31 {
				res.addError(oPath+".obfuscation_mode", "target inbound %s/%s uses awg31, so server_link must also use awg31 (got %q)", targetSrv.ID, targetInb.ID, ob.ObfuscationMode)
			}
			if targetInb.ObfuscationMode == state.ObfuscationPlain && ob.ObfuscationMode == state.ObfuscationAWG31 {
				res.addError(oPath+".obfuscation_mode", "target inbound %s/%s uses plain mode, so server_link cannot use awg31", targetSrv.ID, targetInb.ID)
			}

			// Check link MTU against target inbound MTU.
			if ob.MTU > targetInb.MTU {
				res.addError(oPath+".mtu", "server_link MTU %d exceeds target inbound %s/%s MTU %d", ob.MTU, targetSrv.ID, targetInb.ID, targetInb.MTU)
			}

			// Validate link /32 (and optional IPv6 /128) addresses are inside target inbound subnets and unique.
			targetSubnet, err := netip.ParsePrefix(targetInb.Subnet)
			if err == nil && len(ob.Address) > 0 {
				linkAddr, err := netip.ParsePrefix(ob.Address[0])
				if err == nil {
					if !linkAddr.Addr().Is4() || linkAddr.Bits() != 32 {
						res.addError(oPath+".address[0]", "server_link address %q must be an IPv4 /32", ob.Address[0])
					} else if !targetSubnet.Contains(linkAddr.Addr()) {
						res.addError(oPath+".address[0]", "server_link address %s is outside target inbound subnet %s", ob.Address[0], targetInb.Subnet)
					} else if reason := ipv4NetworkOrBroadcastReason(targetSubnet, linkAddr.Addr()); reason != "" {
						res.addError(oPath+".address[0]", "server_link address %s is the %s address of target inbound subnet %s", ob.Address[0], reason, targetInb.Subnet)
					} else {
						key := targetSrv.ID + "/" + targetInb.ID
						if inboundUsedIPs[key] == nil {
							inboundUsedIPs[key] = make(map[netip.Addr]string)
						}
						if prev, taken := inboundUsedIPs[key][linkAddr.Addr()]; taken {
							res.addError(oPath+".address[0]", "IP %s already assigned to %s on %s", linkAddr.Addr(), prev, key)
						} else {
							inboundUsedIPs[key][linkAddr.Addr()] = oPath
						}
					}
				}
				if len(ob.Address) > 2 {
					res.addError(oPath+".address", "server_link supports at most 2 addresses (IPv4 /32 and optional IPv6 /128), got %d", len(ob.Address))
				}
				if len(ob.Address) > 1 {
					if strings.TrimSpace(targetInb.SubnetV6) == "" {
						res.addError(oPath+".address[1]", "extra server_link address %q requires target inbound %s/%s to configure subnet_v6", ob.Address[1], targetSrv.ID, targetInb.ID)
					} else if targetSubnetV6, err6 := netip.ParsePrefix(targetInb.SubnetV6); err6 == nil && targetSubnetV6.Addr().Is6() && !targetSubnetV6.Addr().Is4In6() {
						linkAddr6, errA := netip.ParsePrefix(ob.Address[1])
						if errA != nil || !linkAddr6.Addr().Is6() || linkAddr6.Addr().Is4In6() || linkAddr6.Bits() != 128 {
							res.addError(oPath+".address[1]", "server_link IPv6 address %q must be a valid IPv6 /128", ob.Address[1])
						} else if !targetSubnetV6.Contains(linkAddr6.Addr()) {
							res.addError(oPath+".address[1]", "server_link IPv6 address %s is outside target inbound subnet_v6 %s", ob.Address[1], targetInb.SubnetV6)
						} else if linkAddr6.Addr() == targetSubnetV6.Masked().Addr() {
							res.addError(oPath+".address[1]", "server_link IPv6 address %s is the subnet router anycast address of %s", ob.Address[1], targetInb.SubnetV6)
						} else {
							key := targetSrv.ID + "/" + targetInb.ID
							if inboundUsedIPs[key] == nil {
								inboundUsedIPs[key] = make(map[netip.Addr]string)
							}
							if prev, taken := inboundUsedIPs[key][linkAddr6.Addr()]; taken {
								res.addError(oPath+".address[1]", "IPv6 %s already assigned to %s on %s", linkAddr6.Addr(), prev, key)
							} else {
								inboundUsedIPs[key][linkAddr6.Addr()] = oPath
							}
						}
					}
				}
			}
		}
	}
	detectProxyJumpCycles(res, serverByID)
	detectServerLinkCycles(res, net)

	// Pass 3: validate clients (keys, IPAM uniqueness, inbound membership, route & cascade MTU).
	clientIDs := make(map[string]bool, len(net.Clients))
	for ci := range net.Clients {
		cl := &net.Clients[ci]
		cPath := fmt.Sprintf("clients[%s]", cl.ID)

		if !isValidID(cl.ID) {
			res.addError(cPath+".id", "invalid client id %q", cl.ID)
		}
		if clientIDs[cl.ID] {
			res.addError(cPath+".id", "duplicate client id %q", cl.ID)
		}
		clientIDs[cl.ID] = true

		if strings.TrimSpace(cl.User) == "" {
			res.addError(cPath+".user", "client user must not be empty")
		}
		if cl.MTU < MinSupportedMTU || cl.MTU > 1500 {
			res.addError(cPath+".mtu", "mtu %d out of supported range %d..1500", cl.MTU, MinSupportedMTU)
		}

		recordPrivKey(cPath, cl.PrivateKey, cl.PublicKey)
		if cl.PreSharedKey != "" {
			if err := crypto.ValidateKey32(cl.PreSharedKey); err != nil {
				res.addError(cPath+".pre_shared_key", "invalid pre_shared_key: %v", err)
			}
		}

		srv := serverByID[cl.ServerID]
		if srv == nil {
			res.addError(cPath+".server_id", "server %q not found", cl.ServerID)
			continue
		}
		inb, _ := srv.FindInbound(cl.InboundID)
		if inb == nil {
			res.addError(cPath+".inbound_id", "inbound %q not found on server %q", cl.InboundID, cl.ServerID)
			continue
		}

		// Client address must be /32 inside inbound subnet and unique.
		addr, err := netip.ParsePrefix(cl.Address)
		if err != nil || !addr.Addr().Is4() || addr.Bits() != 32 {
			res.addError(cPath+".address", "client address %q must be a valid IPv4 /32 CIDR", cl.Address)
		} else {
			if subnet, err := netip.ParsePrefix(inb.Subnet); err == nil {
				if !subnet.Contains(addr.Addr()) {
					res.addError(cPath+".address", "client address %s is outside inbound subnet %s", cl.Address, inb.Subnet)
				} else if reason := ipv4NetworkOrBroadcastReason(subnet, addr.Addr()); reason != "" {
					res.addError(cPath+".address", "client address %s is the %s address of inbound subnet %s", cl.Address, reason, inb.Subnet)
				}
			}
			key := srv.ID + "/" + inb.ID
			if inboundUsedIPs[key] == nil {
				inboundUsedIPs[key] = make(map[netip.Addr]string)
			}
			if prev, taken := inboundUsedIPs[key][addr.Addr()]; taken {
				res.addError(cPath+".address", "IP %s already assigned to %s on %s", addr.Addr(), prev, key)
			} else {
				inboundUsedIPs[key][addr.Addr()] = cPath
			}
		}

		// Optional dual-stack client IPv6 /128 address inside inbound subnet_v6.
		if strings.TrimSpace(cl.AddressV6) != "" {
			if strings.TrimSpace(inb.SubnetV6) == "" {
				res.addError(cPath+".address_v6", "client address_v6 %q requires inbound %s/%s to configure subnet_v6", cl.AddressV6, srv.ID, inb.ID)
			} else {
				addr6, err := netip.ParsePrefix(cl.AddressV6)
				if err != nil || !addr6.Addr().Is6() || addr6.Addr().Is4In6() || addr6.Bits() != 128 {
					res.addError(cPath+".address_v6", "client address_v6 %q must be a valid IPv6 /128 CIDR", cl.AddressV6)
				} else {
					if subnet6, err := netip.ParsePrefix(inb.SubnetV6); err == nil && subnet6.Addr().Is6() && !subnet6.Addr().Is4In6() {
						if !subnet6.Contains(addr6.Addr()) {
							res.addError(cPath+".address_v6", "client address_v6 %s is outside inbound subnet_v6 %s", cl.AddressV6, inb.SubnetV6)
						} else if addr6.Addr() == subnet6.Masked().Addr() {
							res.addError(cPath+".address_v6", "client address_v6 %s is the subnet router anycast address of %s", cl.AddressV6, inb.SubnetV6)
						}
					}
					key := srv.ID + "/" + inb.ID
					if inboundUsedIPs[key] == nil {
						inboundUsedIPs[key] = make(map[netip.Addr]string)
					}
					if prev, taken := inboundUsedIPs[key][addr6.Addr()]; taken {
						res.addError(cPath+".address_v6", "IPv6 %s already assigned to %s on %s", addr6.Addr(), prev, key)
					} else {
						inboundUsedIPs[key][addr6.Addr()] = cPath
					}
				}
			}
		}

		if cl.MTU > inb.MTU {
			res.addError(cPath+".mtu", "client MTU %d exceeds inbound %s MTU %d", cl.MTU, inb.ID, inb.MTU)
		}

		// Check route match and cascade MTU for active clients with a profile.
		if !cl.Revoked && cl.Profile != "" {
			var matchedRoute *state.Route
			for ri := range srv.Routes {
				rt := &srv.Routes[ri]
				if rt.InboundID != inb.ID {
					continue
				}
				for _, p := range rt.MatchProfiles {
					if p == cl.Profile {
						matchedRoute = rt
						break
					}
				}
			}
			if matchedRoute == nil {
				res.addWarning(cPath+".profile", "no route on %s/%s matches profile %q (traffic will be rejected by catch-all rule)", srv.ID, inb.ID, cl.Profile)
			} else if matchedRoute.TargetOutbound != "direct" {
				if ob, _ := srv.FindOutbound(matchedRoute.TargetOutbound); ob != nil {
					if cl.MTU >= ob.MTU {
						res.addError(cPath+".mtu", "cascade MTU violation: client MTU %d must be strictly less than routed outbound %q MTU %d", cl.MTU, ob.ID, ob.MTU)
					}
				}
			}
		}
	}

	return res
}

func validateSSH(res *Result, path string, cfg state.SSHConfig) {
	if cfg.Port < 1 || cfg.Port > 65535 {
		res.addError(path+".port", "SSH port must be in 1..65535, got %d", cfg.Port)
	}
	if !validSSHUserRe.MatchString(cfg.User) {
		res.addError(path+".user", "SSH user %q must be a valid username (alphanumeric, ., _, -)", cfg.User)
	}
	if err := crypto.ValidateSSHHostFingerprint(cfg.HostKeyFingerprint); err != nil {
		res.addError(path+".host_key_fingerprint", "invalid SSH host key fingerprint: %v", err)
	}
	if strings.Contains(cfg.KeyPath, "PRIVATE KEY") || strings.ContainsAny(cfg.KeyPath, "\r\n") {
		res.addError(path+".key_path", "key_path must be a file path, never inline private key material")
	}
	if strings.TrimSpace(cfg.ProxyJump) != "" && strings.TrimSpace(cfg.SOCKS5Proxy) != "" {
		res.addError(path, "proxy_jump and socks5_proxy cannot be set simultaneously")
	}
}

func validateAWGServerConfig(res *Result, path string, cfg *state.AWGServerConfig) {
	if cfg.S1 < 0 || cfg.S2 < 0 || cfg.S3 < 0 || cfg.S4 < 0 {
		res.addError(path, "S1..S4 must be non-negative")
	}
	if cfg.S1 > MaxAWGS1 {
		res.addError(path+".s1", "s1 (%d) exceeds u-sing-box initiation packet limit %d", cfg.S1, MaxAWGS1)
	}
	if cfg.S2 > MaxAWGS2 {
		res.addError(path+".s2", "s2 (%d) exceeds u-sing-box response packet limit %d", cfg.S2, MaxAWGS2)
	}
	if cfg.S3 > MaxAWGS3 {
		res.addError(path+".s3", "s3 (%d) exceeds u-sing-box cookie reply packet limit %d", cfg.S3, MaxAWGS3)
	}
	if cfg.S4 > MaxAWGS4 {
		res.addError(path+".s4", "s4 (%d) exceeds transport packet padding limit %d", cfg.S4, MaxAWGS4)
	}

	if cfg.HeaderProtectionKey != "" {
		if err := crypto.ValidateKey32(cfg.HeaderProtectionKey); err != nil {
			res.addError(path+".header_protection_key", "invalid header_protection_key: %v", err)
		}
		if cfg.S1 < 12 || cfg.S2 < 12 || cfg.S3 < 12 || cfg.S4 < 12 {
			res.addError(path, "when header_protection_key is set, S1..S4 must all be >= 12 (got S1=%d S2=%d S3=%d S4=%d)", cfg.S1, cfg.S2, cfg.S3, cfg.S4)
		}
		if cfg.RandomTrailers && !(cfg.S1 == cfg.S2 && cfg.S2 == cfg.S3 && cfg.S3 == cfg.S4) {
			res.addWarning(path, "with header_protection_key and random_trailers enabled, S1==S2==S3==S4 >= 12 is strongly recommended to prevent packet misclassification")
		}
	}

	// Validate H1..H4 ranges: non-zero and pairwise non-overlapping.
	hVals := []struct {
		name string
		raw  string
	}{
		{"h1", cfg.H1},
		{"h2", cfg.H2},
		{"h3", cfg.H3},
		{"h4", cfg.H4},
	}
	parsedH := make([]Uint32Range, 0, 4)
	parsedNames := make([]string, 0, 4)
	for _, hv := range hVals {
		if strings.TrimSpace(hv.raw) == "" {
			res.addError(path+"."+hv.name, "%s is required for awg31 mode", hv.name)
			continue
		}
		r, err := ParseUint32Range(hv.raw)
		if err != nil {
			res.addError(path+"."+hv.name, "invalid %s: %v", hv.name, err)
			continue
		}
		parsedH = append(parsedH, r)
		parsedNames = append(parsedNames, hv.name)
	}
	for i := 0; i < len(parsedH); i++ {
		for j := i + 1; j < len(parsedH); j++ {
			if RangesOverlap(parsedH[i], parsedH[j]) {
				res.addError(path, "%s (%d-%d) overlaps with %s (%d-%d)",
					parsedNames[i], parsedH[i].Min, parsedH[i].Max,
					parsedNames[j], parsedH[j].Min, parsedH[j].Max)
			}
		}
	}

	if cfg.ClientDefaults != nil {
		if err := ValidateUint16Range(string(cfg.ClientDefaults.PersistentKeepalive), false); err != nil {
			res.addError(path+".client_defaults.persistent_keepalive", "invalid persistent_keepalive: %v", err)
		}
		validateAWGClientConfig(res, path+".client_defaults", &state.AWGClientConfig{
			Jc:                     cfg.ClientDefaults.Jc,
			Jmin:                   cfg.ClientDefaults.Jmin,
			Jmax:                   cfg.ClientDefaults.Jmax,
			I1:                     cfg.ClientDefaults.I1,
			I2:                     cfg.ClientDefaults.I2,
			I3:                     cfg.ClientDefaults.I3,
			I4:                     cfg.ClientDefaults.I4,
			I5:                     cfg.ClientDefaults.I5,
			ContentPaddingAddition: cfg.ClientDefaults.ContentPaddingAddition,
			RekeyAfterTime:         cfg.ClientDefaults.RekeyAfterTime,
			RekeyTimeout:           cfg.ClientDefaults.RekeyTimeout,
			RejectAfterTime:        cfg.ClientDefaults.RejectAfterTime,
			KeepaliveTimeout:       cfg.ClientDefaults.KeepaliveTimeout,
			MaxHandshakeAttempts:   cfg.ClientDefaults.MaxHandshakeAttempts,
		})
	}
}

func validateAWGClientConfig(res *Result, path string, cfg *state.AWGClientConfig) {
	if cfg.Jc < 0 || cfg.Jc > 128 {
		res.addError(path+".jc", "jc must be in 0..128, got %d", cfg.Jc)
	}
	if cfg.Jmin < 0 || cfg.Jmax < 0 {
		res.addError(path, "jmin and jmax must be non-negative")
	}
	if cfg.Jmin > cfg.Jmax {
		res.addError(path, "jmin (%d) must be <= jmax (%d)", cfg.Jmin, cfg.Jmax)
	}
	if cfg.Jc > 0 && cfg.Jmax == 0 {
		res.addError(path+".jmax", "jmax must be > 0 when jc > 0")
	}
	if cfg.Jmax > MaxAWGJmax {
		res.addError(path+".jmax", "jmax (%d) exceeds u-sing-box packet limit %d", cfg.Jmax, MaxAWGJmax)
	}

	cps := []struct {
		name string
		val  string
	}{
		{"i1", cfg.I1},
		{"i2", cfg.I2},
		{"i3", cfg.I3},
		{"i4", cfg.I4},
		{"i5", cfg.I5},
	}
	for _, c := range cps {
		if err := ValidateCPSSignature(c.val); err != nil {
			res.addError(path+"."+c.name, "%v", err)
		}
	}

	if err := ValidateUint16Range(cfg.ContentPaddingAddition, false); err != nil {
		res.addError(path+".content_padding_addition", "%v", err)
	}
	for _, tr := range []struct {
		name string
		val  string
	}{
		{"rekey_after_time", cfg.RekeyAfterTime},
		{"rekey_timeout", cfg.RekeyTimeout},
		{"reject_after_time", cfg.RejectAfterTime},
		{"keepalive_timeout", cfg.KeepaliveTimeout},
		{"max_handshake_attempts", cfg.MaxHandshakeAttempts},
	} {
		if err := ValidateUint16Range(tr.val, true); err != nil {
			res.addError(path+"."+tr.name, "%v", err)
		}
	}
}

func validateExternalOutbound(res *Result, path string, ob *state.Outbound, warpAccounts map[string]string) {
	if ob.Peer == nil {
		res.addError(path+".peer", "external outbound requires peer configuration")
		return
	}
	if !isValidHostOrIP(ob.Peer.Address) {
		res.addError(path+".peer.address", "peer address %q must be a valid IP address or DNS hostname", ob.Peer.Address)
	}
	if ob.Peer.Port < 1 || ob.Peer.Port > 65535 {
		res.addError(path+".peer.port", "peer port must be in 1..65535, got %d", ob.Peer.Port)
	}
	if err := crypto.ValidateKey32(ob.Peer.PublicKey); err != nil {
		res.addError(path+".peer.public_key", "invalid peer public_key: %v", err)
	}
	if ob.Peer.PreSharedKey != "" {
		if err := crypto.ValidateKey32(ob.Peer.PreSharedKey); err != nil {
			res.addError(path+".peer.pre_shared_key", "invalid peer pre_shared_key: %v", err)
		}
	}
	if len(ob.Peer.AllowedIPs) == 0 {
		res.addError(path+".peer.allowed_ips", "peer allowed_ips must not be empty")
	}
	for i, aip := range ob.Peer.AllowedIPs {
		if _, err := netip.ParsePrefix(aip); err != nil {
			res.addError(fmt.Sprintf("%s.peer.allowed_ips[%d]", path, i), "invalid CIDR %q: %v", aip, err)
		}
	}
	if err := ValidateUint16Range(string(ob.Peer.PersistentKeepalive), false); err != nil {
		res.addError(path+".peer.persistent_keepalive", "invalid persistent_keepalive: %v", err)
	}

	hasWireMutation := ob.ObfuscationMode == state.ObfuscationAWG31 || ob.AWGServer != nil
	if len(ob.Peer.Reserved) > 0 {
		if len(ob.Peer.Reserved) != 3 {
			res.addError(path+".peer.reserved", "reserved must have exactly 3 bytes, got %d", len(ob.Peer.Reserved))
		}
		if hasWireMutation {
			res.addError(path+".peer.reserved", "peers[].reserved is incompatible with wire-mutating AWG options (s1..s4, h1..h4, header_protection_key, random_trailers); use plain or client_only mode")
		}
	}

	switch ob.ObfuscationMode {
	case state.ObfuscationPlain:
		if ob.AWGServer != nil {
			res.addError(path+".awg_server", "plain outbound must not set awg_server")
		}
	case state.ObfuscationClientOnly:
		if ob.AWGServer != nil {
			res.addError(path+".awg_server", "client_only outbound must not set wire-mutating awg_server fields (s1..s4, h1..h4, header_protection_key, random_trailers)")
		}
		if ob.AWGClient == nil {
			res.addError(path+".awg_client", "client_only outbound requires awg_client obfuscation parameters (jc/jmin/jmax/i1..i5)")
		} else {
			validateAWGClientConfig(res, path+".awg_client", ob.AWGClient)
		}
	case state.ObfuscationAWG31:
		if ob.AWGServer == nil {
			res.addError(path+".awg_server", "awg31 external outbound requires awg_server parameters")
		} else {
			validateAWGServerConfig(res, path+".awg_server", ob.AWGServer)
		}
		if ob.AWGClient != nil {
			validateAWGClientConfig(res, path+".awg_client", ob.AWGClient)
		}
	default:
		res.addError(path+".obfuscation_mode", "invalid obfuscation_mode %q", ob.ObfuscationMode)
	}

	if ob.Kind == state.OutboundKindWARP && ob.WARPMeta != nil && ob.WARPMeta.AccountID != "" {
		if prev, exists := warpAccounts[ob.WARPMeta.AccountID]; exists {
			res.addError(path+".warp_meta.account_id", "WARP account_id %q is already used by %s; each VPS must have its own unique WARP account", crypto.RedactSecret(ob.WARPMeta.AccountID), prev)
		} else {
			warpAccounts[ob.WARPMeta.AccountID] = path
		}
	}
}

func detectDetourCycles(res *Result, serverPath string, outbounds map[string]*state.Outbound) {
	// 0 = unvisited, 1 = visiting, 2 = visited
	color := make(map[string]int, len(outbounds))
	var dfs func(id string, stack []string)
	dfs = func(id string, stack []string) {
		color[id] = 1
		ob := outbounds[id]
		if ob != nil && ob.Detour != "" && ob.Detour != id {
			if _, ok := outbounds[ob.Detour]; ok {
				switch color[ob.Detour] {
				case 1:
					res.addError(fmt.Sprintf("%s.outbounds[%s].detour", serverPath, id),
						"detour cycle detected: %s -> %s", strings.Join(append(stack, id), " -> "), ob.Detour)
				case 0:
					dfs(ob.Detour, append(stack, id))
				}
			}
		}
		color[id] = 2
	}
	ids := make([]string, 0, len(outbounds))
	for id := range outbounds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if color[id] == 0 {
			dfs(id, nil)
		}
	}
}

func detectProxyJumpCycles(res *Result, serverByID map[string]*state.Server) {
	// 0 = unvisited, 1 = visiting, 2 = visited
	color := make(map[string]int, len(serverByID))
	var dfs func(id string, stack []string)
	dfs = func(id string, stack []string) {
		color[id] = 1
		srv := serverByID[id]
		if srv != nil && srv.SSH.ProxyJump != "" && srv.SSH.ProxyJump != id {
			if _, ok := serverByID[srv.SSH.ProxyJump]; ok {
				switch color[srv.SSH.ProxyJump] {
				case 1:
					res.addError(fmt.Sprintf("servers[%s].ssh.proxy_jump", id),
						"ssh proxy_jump cycle detected: %s -> %s", strings.Join(append(stack, id), " -> "), srv.SSH.ProxyJump)
				case 0:
					dfs(srv.SSH.ProxyJump, append(stack, id))
				}
			}
		}
		color[id] = 2
	}
	ids := make([]string, 0, len(serverByID))
	for id := range serverByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if color[id] == 0 {
			dfs(id, nil)
		}
	}
}

// ipv4NetworkOrBroadcastReason returns "network" or "broadcast" if addr is the
// network or broadcast address of an IPv4 subnet with prefix length < 31.
func ipv4NetworkOrBroadcastReason(subnet netip.Prefix, addr netip.Addr) string {
	if !subnet.IsValid() || !subnet.Addr().Is4() || !addr.Is4() || subnet.Bits() >= 31 {
		return ""
	}
	netAddr := subnet.Masked().Addr()
	if addr == netAddr {
		return "network"
	}
	b := netAddr.As4()
	netUint := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	hostMask := uint32(1)<<(32-subnet.Bits()) - 1
	bcastUint := netUint | hostMask
	bcastAddr := netip.AddrFrom4([4]byte{
		byte(bcastUint >> 24),
		byte(bcastUint >> 16),
		byte(bcastUint >> 8),
		byte(bcastUint),
	})
	if addr == bcastAddr {
		return "broadcast"
	}
	return ""
}

func detectServerLinkCycles(res *Result, net *state.Network) {
	adj := make(map[string][]string, len(net.Servers))
	for _, srv := range net.Servers {
		seen := make(map[string]bool)
		for _, ob := range srv.Outbounds {
			if ob.Kind == state.OutboundKindServerLink && ob.TargetServerID != "" && !seen[ob.TargetServerID] {
				seen[ob.TargetServerID] = true
				adj[srv.ID] = append(adj[srv.ID], ob.TargetServerID)
			}
		}
	}

	color := make(map[string]int, len(net.Servers))
	var dfs func(u string, path []string)
	dfs = func(u string, path []string) {
		color[u] = 1
		for _, v := range adj[u] {
			switch color[v] {
			case 1:
				res.addError("servers", "server_link cycle detected across servers: %s -> %s",
					strings.Join(append(path, u), " -> "), v)
			case 0:
				dfs(v, append(path, u))
			}
		}
		color[u] = 2
	}
	for _, srv := range net.Servers {
		if color[srv.ID] == 0 {
			dfs(srv.ID, nil)
		}
	}
}
