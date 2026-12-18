package ops

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/compiler/usingbox"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

// CheckStatus represents pass, warn, or fail for a single diagnostic check.
type CheckStatus string

const (
	CheckPass CheckStatus = "pass"
	CheckWarn CheckStatus = "warn"
	CheckFail CheckStatus = "fail"
)

// CheckResult is a single doctor check outcome.
type CheckResult struct {
	Scope  string      `json:"scope"`
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	Detail string      `json:"detail"`
}

// DoctorReport aggregates state and live-server diagnostics.
type DoctorReport struct {
	OK     bool          `json:"ok"`
	Checks []CheckResult `json:"checks"`
}

func (r *DoctorReport) Add(scope, name string, status CheckStatus, detail string) {
	r.Checks = append(r.Checks, CheckResult{
		Scope:  scope,
		Name:   name,
		Status: status,
		Detail: detail,
	})
	if status == CheckFail {
		r.OK = false
	}
}

// DiagnoseState runs offline graph, AWG 3.1, IPAM, and cascade MTU diagnostics on network.json.
func DiagnoseState(netState *state.Network, comp *usingbox.Compiler) *DoctorReport {
	rep := &DoctorReport{OK: true}
	vres := validator.Validate(netState)
	if vres.HasErrors() {
		rep.Add("state", "network_invariants", CheckFail, vres.Err().Error())
	} else if len(vres.Issues) > 0 {
		rep.Add("state", "network_invariants", CheckWarn, fmt.Sprintf("%d warning(s) detected", len(vres.Issues)))
	} else {
		rep.Add("state", "network_invariants", CheckPass, fmt.Sprintf("valid (%d servers, %d clients)", len(netState.Servers), len(netState.Clients)))
	}

	if comp != nil {
		for _, srv := range netState.Servers {
			raw, err := comp.CompileServer(netState, srv.ID)
			if err != nil {
				rep.Add(srv.ID, "config_compile", CheckFail, err.Error())
			} else {
				rep.Add(srv.ID, "config_compile", CheckPass, fmt.Sprintf("compiled %d bytes (%s)", len(raw), comp.Name()))
			}
		}
	}
	return rep
}

// DiagnoseOptions configures live SSH server diagnostics.
type DiagnoseOptions struct {
	Paths ProxyPaths
	// CheckWARP opts into outbound ICMP reachability pings to configured WARP endpoints from the server.
	// Disabled by default so doctor never emits unsolicited outbound probes from VPSes.
	CheckWARP bool
}

// DiagnoseServer runs live SSH diagnostics against a target VPS:
// OS/arch, u-sing-box binary, systemd service, UDP inbound ports, config drift, optional WARP reachability, and reboot state.
func DiagnoseServer(ctx context.Context, netState *state.Network, serverID string, comp *usingbox.Compiler, r sshclient.Runner, opts DiagnoseOptions) *DoctorReport {
	rep := &DoctorReport{OK: true}
	paths := opts.Paths.withDefaults()

	srv, _ := netState.FindServer(serverID)
	if srv == nil {
		rep.Add(serverID, "lookup", CheckFail, "server not found in network.json")
		return rep
	}

	// 1. OS & architecture
	probe, err := ProbeServer(ctx, r)
	if err != nil {
		rep.Add(serverID, "os_probe", CheckFail, err.Error())
	} else if probe.IsUbuntuLTS && probe.IsAMD64 {
		rep.Add(serverID, "os_probe", CheckPass, fmt.Sprintf("%s (%s, kernel %s)", probe.OSPrettyName, probe.Arch, probe.Kernel))
	} else {
		rep.Add(serverID, "os_probe", CheckWarn, fmt.Sprintf("non-standard platform: %s (%s)", probe.OSPrettyName, probe.Arch))
	}

	// 2. Binary presence & version
	verRes, err := r.Run(ctx, fmt.Sprintf("%s version 2>/dev/null | head -n1", sshclient.ShellQuote(paths.BinaryPath)))
	if err != nil || strings.TrimSpace(verRes.Stdout) == "" {
		rep.Add(serverID, "proxy_binary", CheckFail, fmt.Sprintf("%s not executable or missing", paths.BinaryPath))
	} else {
		rep.Add(serverID, "proxy_binary", CheckPass, strings.TrimSpace(verRes.Stdout))
	}

	// 3. Systemd service health
	svcRes, err := r.RunSudo(ctx, fmt.Sprintf("systemctl is-active %s", sshclient.ShellQuote(paths.ServiceName)))
	if err != nil || strings.TrimSpace(svcRes.Stdout) != "active" {
		st := "unknown"
		if svcRes != nil {
			st = strings.TrimSpace(svcRes.Stdout)
		}
		rep.Add(serverID, "systemd_service", CheckFail, fmt.Sprintf("service %s state=%q", paths.ServiceName, st))
	} else {
		rep.Add(serverID, "systemd_service", CheckPass, fmt.Sprintf("%s is active", paths.ServiceName))
	}

	// 4. UDP inbound ports check via ss -uln / netstat -uln (exact local port matching)
	if len(srv.Inbounds) > 0 {
		ssRes, err := r.RunSudo(ctx, "ss -uln 2>/dev/null || netstat -uln 2>/dev/null || true")
		if err != nil {
			rep.Add(serverID, "udp_ports", CheckWarn, fmt.Sprintf("could not inspect listening UDP sockets: %v", err))
		} else {
			listening := parseListeningUDPPorts(ssRes.Stdout)
			var missing []string
			for _, inb := range srv.Inbounds {
				if !listening[inb.ListenPort] {
					missing = append(missing, fmt.Sprintf("%s(udp/%d)", inb.ID, inb.ListenPort))
				}
			}
			if len(missing) > 0 {
				rep.Add(serverID, "udp_ports", CheckFail, "not listening on: "+strings.Join(missing, ", "))
			} else {
				rep.Add(serverID, "udp_ports", CheckPass, fmt.Sprintf("all %d inbound UDP port(s) listening", len(srv.Inbounds)))
			}
		}
	}

	// 5. Config drift detection
	if comp != nil {
		diff, err := DiffProxy(ctx, netState, serverID, comp, r, false, paths)
		if err != nil {
			rep.Add(serverID, "config_drift", CheckFail, err.Error())
		} else if diff.InSync {
			sum := diff.LocalSHA256
			if len(sum) > 12 {
				sum = sum[:12]
			}
			rep.Add(serverID, "config_drift", CheckPass, fmt.Sprintf("in sync (sha256=%s)", sum))
		} else {
			rep.Add(serverID, "config_drift", CheckWarn, fmt.Sprintf("drift detected (run `u-vpnet proxy sync %s`)", serverID))
		}
	}

	// 6. Optional WARP outbound endpoint reachability (opt-in only via --check-warp)
	if opts.CheckWARP {
		for _, ob := range srv.Outbounds {
			if ob.Kind == state.OutboundKindWARP && ob.Peer != nil {
				pingCmd := fmt.Sprintf("ping -c 1 -W 2 %s >/dev/null 2>&1", sshclient.ShellQuote(ob.Peer.Address))
				if _, err := r.Run(ctx, pingCmd); err != nil {
					rep.Add(serverID, "warp_"+ob.ID, CheckWarn, fmt.Sprintf("WARP endpoint %s:%d did not respond to ping (UDP may still work; try `outbound generate-warp --probe`)", ob.Peer.Address, ob.Peer.Port))
				} else {
					rep.Add(serverID, "warp_"+ob.ID, CheckPass, fmt.Sprintf("WARP endpoint %s:%d reachable", ob.Peer.Address, ob.Peer.Port))
				}
			}
		}
	}

	// 7. Reboot pending check
	if rbRes, err := r.Run(ctx, "if [ -f /var/run/reboot-required ]; then echo yes; else echo no; fi"); err == nil {
		if strings.TrimSpace(rbRes.Stdout) == "yes" {
			rep.Add(serverID, "reboot_required", CheckWarn, "/var/run/reboot-required is present")
		} else {
			rep.Add(serverID, "reboot_required", CheckPass, "no reboot required")
		}
	}

	return rep
}

// parseListeningUDPPorts extracts exact local UDP port numbers from `ss -uln` or `netstat -uln` output.
func parseListeningUDPPorts(output string) map[int]bool {
	ports := make(map[int]bool)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		// Skip header lines (State/Netid/Proto/Active).
		first := strings.ToLower(fields[0])
		if first == "state" || first == "netid" || first == "proto" || first == "active" {
			continue
		}
		// Determine local address column:
		// - `ss -uln` (no Netid):   State Recv-Q Send-Q LocalAddress:Port PeerAddress:Port  -> fields[3]
		// - `ss -uln` (with Netid): Netid State  Recv-Q Send-Q LocalAddress:Port ...        -> fields[4]
		// - `netstat -uln`:         Proto Recv-Q Send-Q LocalAddress:Port ForeignAddress    -> fields[3]
		var localAddr string
		switch {
		case first == "unconn" || first == "estab" || first == "listen":
			localAddr = fields[3]
		case strings.HasPrefix(first, "udp") && len(fields) >= 5 && (strings.EqualFold(fields[1], "unconn") || strings.EqualFold(fields[1], "estab") || strings.EqualFold(fields[1], "listen")):
			localAddr = fields[4]
		case strings.HasPrefix(first, "udp"):
			localAddr = fields[3]
		default:
			continue
		}
		if port, ok := parseLocalSocketPort(localAddr); ok {
			ports[port] = true
		}
	}
	return ports
}

func parseLocalSocketPort(addr string) (int, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0, false
	}
	// Try standard net.SplitHostPort first (handles 0.0.0.0:51820, [::]:51820, *:51820, 10.0.0.1%eth0:51820).
	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
			return p, true
		}
		return 0, false
	}
	// Handle netstat unbracketed IPv6 format like ":::51820" or "::1:51820" or "fe80::1:51820".
	idx := strings.LastIndexByte(addr, ':')
	if idx < 0 || idx == len(addr)-1 {
		return 0, false
	}
	portStr := addr[idx+1:]
	if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
		// Ensure prefix looks like an IPv6/wildcard address (contains ':' or '*').
		hostPart := addr[:idx]
		if strings.Contains(hostPart, ":") || hostPart == "*" {
			return p, true
		}
	}
	return 0, false
}
