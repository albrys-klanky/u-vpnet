package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/warp"
	"github.com/spf13/cobra"
)

func (a *App) newInboundCmd() *cobra.Command {
	inboundCmd := &cobra.Command{
		Use:   "inbound",
		Short: "Manage AWG server inbounds (awg31 or plain WireGuard-over-awg)",
	}

	var port, mtu int
	var subnet, subnetV6, mode, preset string
	addCmd := &cobra.Command{
		Use:   "add <server-id> <inbound-id>",
		Short: "Add a new AWG inbound endpoint to a server",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID, inboundID := args[0], args[1]
			net, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := net.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}

			addr, err := state.DefaultInboundAddress(subnet)
			if err != nil {
				return err
			}
			addrV6 := ""
			if strings.TrimSpace(subnetV6) != "" {
				addrV6, err = state.DefaultInboundAddressV6(subnetV6)
				if err != nil {
					return err
				}
			}
			priv, pub, err := crypto.GenerateKeyPair()
			if err != nil {
				return err
			}

			inb := state.Inbound{
				ID:              inboundID,
				ObfuscationMode: state.ObfuscationMode(mode),
				ListenPort:      port,
				Subnet:          subnet,
				Address:         addr,
				SubnetV6:        strings.TrimSpace(subnetV6),
				AddressV6:       addrV6,
				MTU:             mtu,
				PrivateKey:      priv,
				PublicKey:       pub,
			}

			switch state.ObfuscationMode(mode) {
			case state.ObfuscationAWG31:
				awgCfg, err := awg.GenerateServerPreset(preset)
				if err != nil {
					return err
				}
				inb.AWG = awgCfg
			case state.ObfuscationPlain:
				// Plain WireGuard mode over "type": "awg" (obfuscation disabled).
			default:
				return fmt.Errorf("invalid --mode %q (supported: awg31, plain)", mode)
			}

			srv.Inbounds = append(srv.Inbounds, inb)
			if err := a.saveState(net); err != nil {
				return err
			}
			if a.JSONOutput {
				res := map[string]any{
					"server_id":        serverID,
					"inbound_id":       inboundID,
					"obfuscation_mode": inb.ObfuscationMode,
					"listen_port":      inb.ListenPort,
					"address":          inb.Address,
					"public_key":       inb.PublicKey,
				}
				if inb.AddressV6 != "" {
					res["subnet_v6"] = inb.SubnetV6
					res["address_v6"] = inb.AddressV6
				}
				return a.writeJSON(res)
			}
			if inb.AddressV6 != "" {
				fmt.Fprintf(a.Out, "Added inbound %s/%s (mode=%s, udp/%d, addr=%s, addr_v6=%s, mtu=%d)\n",
					serverID, inboundID, inb.ObfuscationMode, inb.ListenPort, inb.Address, inb.AddressV6, inb.MTU)
			} else {
				fmt.Fprintf(a.Out, "Added inbound %s/%s (mode=%s, udp/%d, addr=%s, mtu=%d)\n",
					serverID, inboundID, inb.ObfuscationMode, inb.ListenPort, inb.Address, inb.MTU)
			}
			return nil
		},
	}
	addCmd.Flags().IntVar(&port, "port", 51820, "UDP listen port")
	addCmd.Flags().StringVar(&subnet, "subnet", "", "IPv4 tunnel subnet CIDR (e.g. 10.10.0.0/24)")
	addCmd.Flags().StringVar(&subnetV6, "subnet-v6", "", "Optional IPv6 tunnel subnet CIDR for dual-stack (e.g. fd00:10:10::/64)")
	addCmd.Flags().IntVar(&mtu, "mtu", 1280, "Interface MTU")
	addCmd.Flags().StringVar(&mode, "mode", string(state.ObfuscationAWG31), "Obfuscation mode: awg31 or plain")
	addCmd.Flags().StringVar(&preset, "preset", awg.PresetRFStrict, "AWG 3.1 preset when --mode=awg31 (rf-strict, rf-balanced)")
	_ = addCmd.MarkFlagRequired("subnet")

	listCmd := &cobra.Command{
		Use:   "list [<server-id>]",
		Short: "List inbounds across all or one server",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			filter := ""
			if len(args) == 1 {
				filter = args[0]
			}
			for _, srv := range net.Servers {
				if filter != "" && srv.ID != filter {
					continue
				}
				for _, inb := range srv.Inbounds {
					if inb.SubnetV6 != "" {
						fmt.Fprintf(a.Out, "%s/%-16s mode=%-6s udp/%-5d subnet=%-16s subnet_v6=%-20s mtu=%d\n",
							srv.ID, inb.ID, inb.ObfuscationMode, inb.ListenPort, inb.Subnet, inb.SubnetV6, inb.MTU)
					} else {
						fmt.Fprintf(a.Out, "%s/%-16s mode=%-6s udp/%-5d subnet=%-16s mtu=%d\n",
							srv.ID, inb.ID, inb.ObfuscationMode, inb.ListenPort, inb.Subnet, inb.MTU)
					}
				}
			}
			return nil
		},
	}

	removeCmd := &cobra.Command{
		Use:   "remove <server-id> <inbound-id>",
		Short: "Remove an inbound from a server",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := net.FindServer(args[0])
			if srv == nil {
				return fmt.Errorf("server %q not found", args[0])
			}
			_, idx := srv.FindInbound(args[1])
			if idx < 0 {
				return fmt.Errorf("inbound %q not found on %q", args[1], args[0])
			}
			srv.Inbounds = append(srv.Inbounds[:idx], srv.Inbounds[idx+1:]...)
			if err := a.saveState(net); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Removed inbound %s/%s\n", args[0], args[1])
			return nil
		},
	}

	inboundCmd.AddCommand(addCmd, listCmd, removeCmd)
	return inboundCmd
}

func (a *App) newOutboundCmd() *cobra.Command {
	outboundCmd := &cobra.Command{
		Use:   "outbound",
		Short: "Manage AWG outbounds (external .conf import and server-to-server links)",
	}

	// outbound import
	var impFrom, impKind, impDetour, impEndpoint string
	var impObfuscate bool
	var impMTU int
	importCmd := &cobra.Command{
		Use:   "import <server-id> <outbound-id>",
		Short: "Import an external WireGuard/AWG .conf (WARP, Proton VPN, Amnezia Premium, custom)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID, outboundID := args[0], args[1]
			net, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := net.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}

			raw, err := os.ReadFile(impFrom)
			if err != nil {
				return fmt.Errorf("read config %q: %w", impFrom, err)
			}
			parsed, err := awg.ParseConf(string(raw))
			if err != nil {
				return fmt.Errorf("parse %q: %w", impFrom, err)
			}
			ob, err := parsed.ToOutbound(awg.ImportOptions{
				ID:               outboundID,
				Kind:             state.OutboundKind(impKind),
				Detour:           impDetour,
				Obfuscate:        impObfuscate,
				EndpointOverride: impEndpoint,
				MTUOverride:      impMTU,
			})
			if err != nil {
				return err
			}
			srv.Outbounds = append(srv.Outbounds, *ob)
			if err := a.saveState(net); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Imported %s outbound %s/%s (mode=%s, endpoint=%s:%d, mtu=%d)\n",
				ob.Kind, serverID, ob.ID, ob.ObfuscationMode, ob.Peer.Address, ob.Peer.Port, ob.MTU)
			return nil
		},
	}
	importCmd.Flags().StringVar(&impFrom, "from", "", "Path to WireGuard/AWG .conf file (required)")
	importCmd.Flags().StringVar(&impKind, "kind", string(state.OutboundKindCustom), "Provider kind: warp, proton, amnezia, custom")
	importCmd.Flags().BoolVar(&impObfuscate, "obfuscate", false, "Apply client-only AWG obfuscation (Jc/Jmin/Jmax/I1)")
	importCmd.Flags().StringVar(&impEndpoint, "endpoint", "", "Override peer Endpoint ip:port")
	importCmd.Flags().StringVar(&impDetour, "detour", "", "Optional parent outbound tag on the same server")
	importCmd.Flags().IntVar(&impMTU, "mtu", 0, "Override interface MTU")
	_ = importCmd.MarkFlagRequired("from")

	// outbound add-link
	var toServer, toInbound, linkDetour, linkMode string
	var linkMTU int
	var linkPSK bool
	addLinkCmd := &cobra.Command{
		Use:   "add-link <from-server> <outbound-id>",
		Short: "Create a server-to-server AWG link (automatically allocates IP and syncs target inbound peer)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			fromServer, outboundID := args[0], args[1]
			net, err := a.loadState()
			if err != nil {
				return err
			}
			srcSrv, _ := net.FindServer(fromServer)
			if srcSrv == nil {
				return fmt.Errorf("source server %q not found", fromServer)
			}
			dstSrv, _ := net.FindServer(toServer)
			if dstSrv == nil {
				return fmt.Errorf("target server %q not found", toServer)
			}
			dstInb, _ := dstSrv.FindInbound(toInbound)
			if dstInb == nil {
				return fmt.Errorf("target inbound %q not found on %q", toInbound, toServer)
			}

			allocIP, err := net.AllocateInboundIP(toServer, toInbound)
			if err != nil {
				return fmt.Errorf("allocate IP on %s/%s: %w", toServer, toInbound, err)
			}
			addrs := []string{allocIP}
			allocIPv6, err := net.AllocateInboundIPv6(toServer, toInbound)
			if err != nil {
				return fmt.Errorf("allocate IPv6 on %s/%s: %w", toServer, toInbound, err)
			}
			if allocIPv6 != "" {
				addrs = append(addrs, allocIPv6)
			}
			priv, pub, err := crypto.GenerateKeyPair()
			if err != nil {
				return err
			}
			psk := ""
			if linkPSK {
				psk, err = crypto.GenerateRandomKey32()
				if err != nil {
					return err
				}
			}

			mode := state.ObfuscationMode(linkMode)
			if linkMode == "" {
				mode = dstInb.ObfuscationMode
			}
			mtu := linkMTU
			if mtu <= 0 {
				mtu = net.Defaults.LinkMTU
			}
			if mtu <= 0 {
				mtu = 1180
			}

			ob := state.Outbound{
				ID:                  outboundID,
				Kind:                state.OutboundKindServerLink,
				ObfuscationMode:     mode,
				Detour:              linkDetour,
				MTU:                 mtu,
				TargetServerID:      toServer,
				TargetInboundID:     toInbound,
				PrivateKey:          priv,
				PublicKey:           pub,
				PreSharedKey:        psk,
				Address:             addrs,
				PersistentKeepalive: "25",
			}

			srcSrv.Outbounds = append(srcSrv.Outbounds, ob)
			if err := a.saveState(net); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Added server_link %s/%s -> %s/%s (ip=%s, mode=%s, detour=%q, mtu=%d)\n",
				fromServer, outboundID, toServer, toInbound, strings.Join(addrs, ","), mode, linkDetour, mtu)
			return nil
		},
	}
	addLinkCmd.Flags().StringVar(&toServer, "to-server", "", "Target server ID (required)")
	addLinkCmd.Flags().StringVar(&toInbound, "to-inbound", "", "Target inbound ID (required)")
	addLinkCmd.Flags().StringVar(&linkDetour, "detour", "", "Optional parent outbound tag on from-server (e.g. ru-warp)")
	addLinkCmd.Flags().IntVar(&linkMTU, "mtu", 0, "Link MTU (defaults to network defaults.link_mtu; must be < parent detour MTU and <= target inbound MTU)")
	addLinkCmd.Flags().StringVar(&linkMode, "mode", "", "Obfuscation mode (defaults to target inbound mode)")
	addLinkCmd.Flags().BoolVar(&linkPSK, "psk", false, "Generate a 32-byte PreSharedKey for this link")
	_ = addLinkCmd.MarkFlagRequired("to-server")
	_ = addLinkCmd.MarkFlagRequired("to-inbound")

	// outbound list
	listCmd := &cobra.Command{
		Use:   "list [<server-id>]",
		Short: "List outbounds across all or one server",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			filter := ""
			if len(args) == 1 {
				filter = args[0]
			}
			for _, srv := range net.Servers {
				if filter != "" && srv.ID != filter {
					continue
				}
				for _, ob := range srv.Outbounds {
					target := ""
					if ob.Kind == state.OutboundKindServerLink {
						target = ob.TargetServerID + "/" + ob.TargetInboundID
					} else if ob.Peer != nil {
						target = fmt.Sprintf("%s:%d", ob.Peer.Address, ob.Peer.Port)
					}
					fmt.Fprintf(a.Out, "%s/%-16s kind=%-11s mode=%-11s detour=%-12s mtu=%d -> %s\n",
						srv.ID, ob.ID, ob.Kind, ob.ObfuscationMode, ob.Detour, ob.MTU, target)
				}
			}
			return nil
		},
	}

	// outbound remove
	removeCmd := &cobra.Command{
		Use:   "remove <server-id> <outbound-id>",
		Short: "Remove an outbound from a server",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := net.FindServer(args[0])
			if srv == nil {
				return fmt.Errorf("server %q not found", args[0])
			}
			_, idx := srv.FindOutbound(args[1])
			if idx < 0 {
				return fmt.Errorf("outbound %q not found on %q", args[1], args[0])
			}
			srv.Outbounds = append(srv.Outbounds[:idx], srv.Outbounds[idx+1:]...)
			if err := a.saveState(net); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Removed outbound %s/%s\n", args[0], args[1])
			return nil
		},
	}

	// outbound generate-warp
	var warpObfuscate, warpProbe, warpIPv6 bool
	var warpEndpoint, warpProxy, warpViaServer, warpDetour string
	var warpMTU int
	genWarpCmd := &cobra.Command{
		Use:   "generate-warp <server-id> <outbound-id>",
		Short: "Register a fresh Cloudflare WARP account via native API and add as an AWG outbound",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID, outboundID := args[0], args[1]
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := netState.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}
			// Pre-flight validation BEFORE performing remote WARP registration or SSH probing.
			if existing, _ := srv.FindOutbound(outboundID); existing != nil {
				return fmt.Errorf("outbound %q already exists on server %q", outboundID, serverID)
			}
			if existingInb, _ := srv.FindInbound(outboundID); existingInb != nil {
				return fmt.Errorf("endpoint tag %q already used by inbound on server %q", outboundID, serverID)
			}
			if strings.TrimSpace(warpProxy) != "" && strings.TrimSpace(warpViaServer) != "" {
				return fmt.Errorf("--proxy and --via-server cannot be used simultaneously")
			}
			if warpEndpoint != "" {
				h, ps, err := net.SplitHostPort(warpEndpoint)
				if err != nil || strings.TrimSpace(h) == "" {
					return fmt.Errorf("invalid --endpoint %q (expected host:port)", warpEndpoint)
				}
				p, err := strconv.Atoi(ps)
				if err != nil || p < 1 || p > 65535 {
					return fmt.Errorf("invalid --endpoint port %q (must be 1..65535)", ps)
				}
			}
			if warpDetour != "" {
				if warpDetour == outboundID {
					return fmt.Errorf("outbound %q cannot detour through itself", outboundID)
				}
				if parent, _ := srv.FindOutbound(warpDetour); parent == nil {
					return fmt.Errorf("detour outbound %q not found on server %q", warpDetour, serverID)
				}
			}
			var viaSrv *state.Server
			if warpViaServer != "" {
				viaSrv, _ = netState.FindServer(warpViaServer)
				if viaSrv == nil {
					return fmt.Errorf("--via-server %q not found", warpViaServer)
				}
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
			defer cancel()

			clientOpts := warp.ClientOptions{
				BaseURL:  a.WARPAPIBaseURL,
				ProxyURL: warpProxy,
			}

			if viaSrv != nil {
				viaRunner, err := a.dialServer(ctx, netState, viaSrv)
				if err != nil {
					return fmt.Errorf("connect --via-server %q: %w", warpViaServer, err)
				}
				defer viaRunner.Close()
				clientOpts.DialContext = viaRunner.DialContext
			}

			wc, err := warp.NewClient(clientOpts)
			if err != nil {
				return err
			}
			acc, err := wc.Register(ctx)
			if err != nil {
				return err
			}

			endpoint := warpEndpoint
			if warpProbe && endpoint == "" {
				probeRunner, err := a.dialServer(ctx, netState, srv)
				if err != nil {
					return fmt.Errorf("connect %q for --probe: %w", srv.ID, err)
				}
				probes, probeErr := warp.ProbeEndpoints(ctx, probeRunner, warp.DefaultProbeEndpoints)
				_ = probeRunner.Close()
				if probeErr != nil {
					return probeErr
				}
				for _, p := range probes {
					if p.Reachable {
						endpoint = p.Endpoint
						break
					}
				}
			}

			mtu := warpMTU
			if mtu <= 0 {
				mtu = netState.Defaults.WARPMTU
			}
			ob, err := acc.ToOutbound(warp.OutboundOptions{
				ID:               outboundID,
				Detour:           warpDetour,
				Obfuscate:        warpObfuscate,
				EndpointOverride: endpoint,
				MTU:              mtu,
				IncludeIPv6:      warpIPv6,
			})
			if err != nil {
				return err
			}

			srv.Outbounds = append(srv.Outbounds, *ob)
			if err := a.saveState(netState); err != nil {
				return err
			}
			if a.JSONOutput {
				return a.writeJSON(map[string]any{
					"server_id":        serverID,
					"outbound_id":      ob.ID,
					"obfuscation_mode": ob.ObfuscationMode,
					"endpoint":         fmt.Sprintf("%s:%d", ob.Peer.Address, ob.Peer.Port),
					"reserved":         ob.Peer.Reserved,
					"mtu":              ob.MTU,
					"account_id":       crypto.RedactSecret(ob.WARPMeta.AccountID),
				})
			}
			fmt.Fprintf(a.Out, "Generated WARP outbound %s/%s (mode=%s, endpoint=%s:%d, reserved=%v, mtu=%d)\n",
				serverID, ob.ID, ob.ObfuscationMode, ob.Peer.Address, ob.Peer.Port, []uint8(ob.Peer.Reserved), ob.MTU)
			return nil
		},
	}
	genWarpCmd.Flags().BoolVar(&warpObfuscate, "obfuscate", false, "Apply client-only AWG obfuscation (Jc/Jmin/Jmax/I1) while keeping reserved")
	genWarpCmd.Flags().StringVar(&warpEndpoint, "endpoint", "", "Override WARP peer endpoint ip:port")
	genWarpCmd.Flags().StringVar(&warpProxy, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL for WARP API calls")
	genWarpCmd.Flags().StringVar(&warpViaServer, "via-server", "", "Tunnel WARP API calls over SSH via a server in network.json")
	genWarpCmd.Flags().BoolVar(&warpProbe, "probe", false, "Probe reachable WARP endpoints from target server over SSH")
	genWarpCmd.Flags().StringVar(&warpDetour, "detour", "", "Optional parent outbound tag on the same server")
	genWarpCmd.Flags().IntVar(&warpMTU, "mtu", 0, "Override WARP MTU (defaults to network defaults.warp_mtu)")
	genWarpCmd.Flags().BoolVar(&warpIPv6, "ipv6", false, "Include WARP IPv6 /128 address in outbound interface")

	outboundCmd.AddCommand(genWarpCmd, importCmd, addLinkCmd, listCmd, removeCmd)
	return outboundCmd
}

func (a *App) newRouteCmd() *cobra.Command {
	routeCmd := &cobra.Command{
		Use:   "route",
		Short: "Manage routing rules mapping inbound client profiles or source CIDRs to outbounds",
	}

	var inboundID, targetOutbound string
	var profiles, sourceCIDRs []string
	addCmd := &cobra.Command{
		Use:   "add <server-id> <route-id>",
		Short: "Add a routing rule on a server",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID, routeID := args[0], args[1]
			net, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := net.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}
			rt := state.Route{
				ID:             routeID,
				InboundID:      inboundID,
				MatchProfiles:  profiles,
				SourceIPCIDRs:  sourceCIDRs,
				TargetOutbound: targetOutbound,
			}
			srv.Routes = append(srv.Routes, rt)
			if err := a.saveState(net); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Added route %s/%s: %s (profiles=%v cidrs=%v) -> %s\n",
				serverID, routeID, inboundID, profiles, sourceCIDRs, targetOutbound)
			return nil
		},
	}
	addCmd.Flags().StringVar(&inboundID, "inbound", "", "Source inbound ID (required)")
	addCmd.Flags().StringSliceVar(&profiles, "profile", nil, "Client profile name(s) to match")
	addCmd.Flags().StringSliceVar(&sourceCIDRs, "source-cidr", nil, "Explicit source IP CIDR(s) to match")
	addCmd.Flags().StringVar(&targetOutbound, "outbound", "", "Target outbound ID or \"direct\" (required)")
	_ = addCmd.MarkFlagRequired("inbound")
	_ = addCmd.MarkFlagRequired("outbound")

	listCmd := &cobra.Command{
		Use:   "list [<server-id>]",
		Short: "List routes across all or one server",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			filter := ""
			if len(args) == 1 {
				filter = args[0]
			}
			for _, srv := range net.Servers {
				if filter != "" && srv.ID != filter {
					continue
				}
				for _, rt := range srv.Routes {
					fmt.Fprintf(a.Out, "%s/%-14s in=%-12s profiles=[%s] cidrs=[%s] -> %s\n",
						srv.ID, rt.ID, rt.InboundID,
						strings.Join(rt.MatchProfiles, ","),
						strings.Join(rt.SourceIPCIDRs, ","),
						rt.TargetOutbound)
				}
			}
			return nil
		},
	}

	removeCmd := &cobra.Command{
		Use:   "remove <server-id> <route-id>",
		Short: "Remove a route from a server",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := net.FindServer(args[0])
			if srv == nil {
				return fmt.Errorf("server %q not found", args[0])
			}
			_, idx := srv.FindRoute(args[1])
			if idx < 0 {
				return fmt.Errorf("route %q not found on %q", args[1], args[0])
			}
			srv.Routes = append(srv.Routes[:idx], srv.Routes[idx+1:]...)
			if err := a.saveState(net); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Removed route %s/%s\n", args[0], args[1])
			return nil
		},
	}

	routeCmd.AddCommand(addCmd, listCmd, removeCmd)
	return routeCmd
}
