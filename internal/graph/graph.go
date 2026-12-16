package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/state"
)

// dotEscape escapes characters inside a Graphviz DOT double-quoted string.
func dotEscape(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`"`, `\"`,
		"\r", `\r`,
		"\n", `\n`,
	)
	return r.Replace(s)
}

// RenderASCII renders a human-readable ASCII summary of the VPN network topology.
func RenderASCII(net *state.Network) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Network: %s (engine=%s, servers=%d, clients=%d)\n",
		net.NetworkName, net.Engine.Type, len(net.Servers), len(net.Clients))

	servers := append([]state.Server(nil), net.Servers...)
	sort.Slice(servers, func(i, j int) bool { return servers[i].ID < servers[j].ID })

	for _, srv := range servers {
		role := srv.Role
		if role == "" {
			role = "node"
		}
		fmt.Fprintf(&sb, "\n[%s] (%s) host=%s\n", srv.ID, role, srv.Host)

		for _, inb := range srv.Inbounds {
			activeClients := net.ActiveClientsForInbound(srv.ID, inb.ID)
			inLinks := net.IncomingLinksToInbound(srv.ID, inb.ID)
			fmt.Fprintf(&sb, "  IN  %s (awg:%s, udp/%d, %s, mtu=%d, clients=%d, incoming_links=%d)\n",
				inb.ID, inb.ObfuscationMode, inb.ListenPort, inb.Subnet, inb.MTU, len(activeClients), len(inLinks))
		}

		for _, ob := range srv.Outbounds {
			detour := ""
			if ob.Detour != "" {
				detour = fmt.Sprintf(" via detour(%s)", ob.Detour)
			}
			target := ""
			if ob.Kind == state.OutboundKindServerLink {
				target = fmt.Sprintf(" -> %s/%s", ob.TargetServerID, ob.TargetInboundID)
			} else if ob.Peer != nil {
				target = fmt.Sprintf(" -> %s:%d", ob.Peer.Address, ob.Peer.Port)
			}
			fmt.Fprintf(&sb, "  OUT %s (kind=%s, awg:%s, mtu=%d)%s%s\n",
				ob.ID, ob.Kind, ob.ObfuscationMode, ob.MTU, detour, target)
		}

		for _, rt := range srv.Routes {
			match := ""
			if len(rt.MatchProfiles) > 0 {
				match = "profiles=[" + strings.Join(rt.MatchProfiles, ",") + "]"
			}
			if len(rt.SourceIPCIDRs) > 0 {
				if match != "" {
					match += " "
				}
				match += "cidrs=[" + strings.Join(rt.SourceIPCIDRs, ",") + "]"
			}
			fmt.Fprintf(&sb, "  RT  %s: %s (%s) ==> %s\n", rt.ID, rt.InboundID, match, rt.TargetOutbound)
		}
	}

	return sb.String()
}

// RenderDOT renders the network topology as a Graphviz DOT directed graph.
func RenderDOT(net *state.Network) string {
	var sb strings.Builder
	sb.WriteString("digraph awgmesh {\n")
	sb.WriteString("  rankdir=LR;\n")
	sb.WriteString("  node [shape=box, fontname=\"Helvetica\"];\n")

	servers := append([]state.Server(nil), net.Servers...)
	sort.Slice(servers, func(i, j int) bool { return servers[i].ID < servers[j].ID })

	for _, srv := range servers {
		srvID := dotEscape(srv.ID)
		fmt.Fprintf(&sb, "  subgraph \"cluster_%s\" {\n", srvID)
		fmt.Fprintf(&sb, "    label=\"%s (%s)\";\n", srvID, dotEscape(srv.Host))
		for _, inb := range srv.Inbounds {
			inbID := dotEscape(inb.ID)
			fmt.Fprintf(&sb, "    \"%s:%s\" [label=\"IN %s\\nawg:%s :%d\"];\n",
				srvID, inbID, inbID, dotEscape(string(inb.ObfuscationMode)), inb.ListenPort)
		}
		for _, ob := range srv.Outbounds {
			obID := dotEscape(ob.ID)
			fmt.Fprintf(&sb, "    \"%s:%s\" [label=\"OUT %s\\n%s (%s) mtu=%d\"];\n",
				srvID, obID, obID, dotEscape(string(ob.Kind)), dotEscape(string(ob.ObfuscationMode)), ob.MTU)
		}
		fmt.Fprintf(&sb, "    \"%s:direct\" [label=\"direct\", style=dashed];\n", srvID)
		for _, rt := range srv.Routes {
			label := strings.Join(rt.MatchProfiles, ",")
			if label == "" {
				label = strings.Join(rt.SourceIPCIDRs, ",")
			}
			fmt.Fprintf(&sb, "    \"%s:%s\" -> \"%s:%s\" [label=\"%s\"];\n",
				srvID, dotEscape(rt.InboundID), srvID, dotEscape(rt.TargetOutbound), dotEscape(label))
		}
		for _, ob := range srv.Outbounds {
			if ob.Detour != "" {
				fmt.Fprintf(&sb, "    \"%s:%s\" -> \"%s:%s\" [style=dotted, label=\"detour\"];\n",
					srvID, dotEscape(ob.ID), srvID, dotEscape(ob.Detour))
			}
		}
		sb.WriteString("  }\n")
	}

	// Cross-server edges.
	for _, srv := range servers {
		srvID := dotEscape(srv.ID)
		for _, ob := range srv.Outbounds {
			if ob.Kind == state.OutboundKindServerLink {
				fmt.Fprintf(&sb, "  \"%s:%s\" -> \"%s:%s\" [penwidth=2, label=\"server_link\"];\n",
					srvID, dotEscape(ob.ID), dotEscape(ob.TargetServerID), dotEscape(ob.TargetInboundID))
			}
		}
	}

	sb.WriteString("}\n")
	return sb.String()
}
