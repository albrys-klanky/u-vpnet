package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
	"github.com/spf13/cobra"
)

func (a *App) newClientCmd() *cobra.Command {
	clientCmd := &cobra.Command{
		Use:   "client",
		Short: "Manage VPN end-user clients, AWG 3.1 .conf export, and revocation",
	}

	// client add
	var serverID, inboundID, profile, clientID string
	var mtu int
	var withPSK bool
	addCmd := &cobra.Command{
		Use:   "add <user>",
		Short: "Add a single VPN client profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			user := args[0]
			net, err := a.loadState()
			if err != nil {
				return err
			}
			cl, err := addClientRecord(net, user, clientID, serverID, inboundID, profile, mtu, withPSK)
			if err != nil {
				return err
			}
			if err := a.saveState(net); err != nil {
				return err
			}
			if a.JSONOutput {
				res := map[string]any{
					"id":      cl.ID,
					"user":    cl.User,
					"profile": cl.Profile,
					"address": cl.Address,
					"mtu":     cl.MTU,
				}
				if cl.AddressV6 != "" {
					res["address_v6"] = cl.AddressV6
				}
				return a.writeJSON(res)
			}
			if cl.AddressV6 != "" {
				fmt.Fprintf(a.Out, "Added client %q (user=%s, profile=%s, ip=%s, ip6=%s, mtu=%d)\n",
					cl.ID, cl.User, cl.Profile, cl.Address, cl.AddressV6, cl.MTU)
			} else {
				fmt.Fprintf(a.Out, "Added client %q (user=%s, profile=%s, ip=%s, mtu=%d)\n",
					cl.ID, cl.User, cl.Profile, cl.Address, cl.MTU)
			}
			return nil
		},
	}
	addCmd.Flags().StringVar(&serverID, "server", "", "Entry server ID (required)")
	addCmd.Flags().StringVar(&inboundID, "inbound", "", "Entry inbound ID (required)")
	addCmd.Flags().StringVar(&profile, "profile", "", "Routing profile name (e.g. warp, nl-direct, nl-warp)")
	addCmd.Flags().StringVar(&clientID, "id", "", "Custom client ID (defaults to <user>-<profile>)")
	addCmd.Flags().IntVar(&mtu, "mtu", 0, "Client MTU (auto-calculated from route hop depth if 0)")
	addCmd.Flags().BoolVar(&withPSK, "psk", false, "Generate a unique 32-byte PreSharedKey")
	_ = addCmd.MarkFlagRequired("server")
	_ = addCmd.MarkFlagRequired("inbound")

	// client list
	var filterUser, filterServer string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List VPN clients",
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			var out []state.Client
			for _, cl := range net.Clients {
				if filterUser != "" && cl.User != filterUser {
					continue
				}
				if filterServer != "" && cl.ServerID != filterServer {
					continue
				}
				out = append(out, cl)
			}
			if a.JSONOutput {
				if !a.ShowSecrets {
					for i := range out {
						out[i].PrivateKey = crypto.RedactSecret(out[i].PrivateKey)
						out[i].PreSharedKey = crypto.RedactSecret(out[i].PreSharedKey)
					}
				}
				return a.writeJSON(out)
			}
			if len(out) == 0 {
				fmt.Fprintln(a.Out, "No clients found.")
				return nil
			}
			for _, cl := range out {
				status := "active"
				if cl.Revoked {
					status = "revoked"
				}
				if cl.AddressV6 != "" {
					fmt.Fprintf(a.Out, "%-20s user=%-10s profile=%-12s %s/%s ip=%-14s ip6=%-24s mtu=%d [%s]\n",
						cl.ID, cl.User, cl.Profile, cl.ServerID, cl.InboundID, cl.Address, cl.AddressV6, cl.MTU, status)
				} else {
					fmt.Fprintf(a.Out, "%-20s user=%-10s profile=%-12s %s/%s ip=%-14s mtu=%d [%s]\n",
						cl.ID, cl.User, cl.Profile, cl.ServerID, cl.InboundID, cl.Address, cl.MTU, status)
				}
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&filterUser, "user", "", "Filter by username")
	listCmd.Flags().StringVar(&filterServer, "server", "", "Filter by server ID")

	// client export
	var exportUser, outDir string
	exportCmd := &cobra.Command{
		Use:   "export [<client-id>]",
		Short: "Export AWG 3.1 client .conf file(s) (0600)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			var targets []state.Client
			if len(args) == 1 {
				cl, _ := net.FindClient(args[0])
				if cl == nil {
					return fmt.Errorf("client %q not found", args[0])
				}
				targets = append(targets, *cl)
			} else if exportUser != "" {
				for _, cl := range net.Clients {
					if cl.User == exportUser && !cl.Revoked {
						targets = append(targets, cl)
					}
				}
			} else {
				return fmt.Errorf("specify <client-id> or --user <name>")
			}
			if len(targets) == 0 {
				return fmt.Errorf("no active clients matched export selector")
			}

			if outDir != "" {
				if err := os.MkdirAll(outDir, 0o700); err != nil {
					return fmt.Errorf("create output directory %q: %w", outDir, err)
				}
			}

			for _, cl := range targets {
				conf, err := awg.RenderClientConf(net, cl.ID)
				if err != nil {
					return err
				}
				if outDir != "" {
					confPath, err := safeClientConfPath(outDir, cl.ID)
					if err != nil {
						return err
					}
					if err := awg.WriteSecretFile0600(confPath, []byte(conf)); err != nil {
						return fmt.Errorf("write %q: %w", confPath, err)
					}
					fmt.Fprintf(a.Out, "Exported %s (0600)\n", confPath)
				} else {
					fmt.Fprintf(a.Out, "### %s.conf ###\n%s\n", cl.ID, conf)
				}
			}
			return nil
		},
	}
	exportCmd.Flags().StringVar(&exportUser, "user", "", "Export all active profiles for a user")
	exportCmd.Flags().StringVar(&outDir, "out-dir", "", "Write 0600 .conf files into this directory")

	// client revoke
	revokeCmd := &cobra.Command{
		Use:   "revoke <client-id>",
		Short: "Revoke a client (removes peer on next render/sync while keeping IP reserved)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			cl, _ := net.FindClient(args[0])
			if cl == nil {
				return fmt.Errorf("client %q not found", args[0])
			}
			cl.Revoked = true
			if err := a.saveState(net); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Revoked client %q\n", cl.ID)
			return nil
		},
	}

	// client add-bundle
	var bundleServer, bundleInbound, bundleOutDir string
	var bundleProfiles []string
	var bundlePSK bool
	addBundleCmd := &cobra.Command{
		Use:   "add-bundle <user>",
		Short: "Create multiple routing profiles for a user atomically (e.g. --profiles warp,nl-direct,nl-warp)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			user := args[0]
			if len(bundleProfiles) == 0 {
				return fmt.Errorf("specify at least one profile via --profiles (e.g. warp,nl-direct,nl-warp)")
			}
			cleanProfiles := make([]string, 0, len(bundleProfiles))
			seenProfiles := make(map[string]bool, len(bundleProfiles))
			for _, rawProf := range bundleProfiles {
				prof := strings.TrimSpace(rawProf)
				if prof == "" {
					return fmt.Errorf("--profiles contains an empty profile name")
				}
				if seenProfiles[prof] {
					return fmt.Errorf("--profiles contains duplicate profile %q", prof)
				}
				seenProfiles[prof] = true
				cleanProfiles = append(cleanProfiles, prof)
			}

			netState, err := a.loadState()
			if err != nil {
				return err
			}
			var created []state.Client
			for _, prof := range cleanProfiles {
				cl, err := addClientRecord(netState, user, "", bundleServer, bundleInbound, prof, 0, bundlePSK)
				if err != nil {
					return err
				}
				created = append(created, *cl)
			}
			if err := a.saveState(netState); err != nil {
				return err
			}

			if bundleOutDir != "" {
				if err := os.MkdirAll(bundleOutDir, 0o700); err != nil {
					return fmt.Errorf("create output directory %q: %w", bundleOutDir, err)
				}
				for _, cl := range created {
					conf, err := awg.RenderClientConf(netState, cl.ID)
					if err != nil {
						return err
					}
					confPath, err := safeClientConfPath(bundleOutDir, cl.ID)
					if err != nil {
						return err
					}
					if err := awg.WriteSecretFile0600(confPath, []byte(conf)); err != nil {
						return err
					}
				}
			}

			if a.JSONOutput {
				out := make([]map[string]any, 0, len(created))
				for _, cl := range created {
					entry := map[string]any{
						"id":      cl.ID,
						"user":    cl.User,
						"profile": cl.Profile,
						"address": cl.Address,
						"mtu":     cl.MTU,
					}
					if cl.AddressV6 != "" {
						entry["address_v6"] = cl.AddressV6
					}
					out = append(out, entry)
				}
				return a.writeJSON(out)
			}
			fmt.Fprintf(a.Out, "Created %d client profiles for %q:\n", len(created), user)
			for _, cl := range created {
				if cl.AddressV6 != "" {
					fmt.Fprintf(a.Out, "  - %-20s ip=%-14s ip6=%-24s mtu=%d\n", cl.ID, cl.Address, cl.AddressV6, cl.MTU)
				} else {
					fmt.Fprintf(a.Out, "  - %-20s ip=%-14s mtu=%d\n", cl.ID, cl.Address, cl.MTU)
				}
			}
			if bundleOutDir != "" {
				fmt.Fprintf(a.Out, "Exported bundle files (0600) to %s\n", bundleOutDir)
			}
			return nil
		},
	}
	addBundleCmd.Flags().StringVar(&bundleServer, "server", "", "Entry server ID (required)")
	addBundleCmd.Flags().StringVar(&bundleInbound, "inbound", "", "Entry inbound ID (required)")
	addBundleCmd.Flags().StringSliceVar(&bundleProfiles, "profiles", []string{"warp", "nl-direct", "nl-warp"}, "Comma-separated routing profiles to create")
	addBundleCmd.Flags().BoolVar(&bundlePSK, "psk", false, "Generate unique PreSharedKey per profile")
	addBundleCmd.Flags().StringVar(&bundleOutDir, "export-dir", "", "Optional directory to immediately export 0600 .conf files")
	_ = addBundleCmd.MarkFlagRequired("server")
	_ = addBundleCmd.MarkFlagRequired("inbound")

	clientCmd.AddCommand(addCmd, addBundleCmd, listCmd, exportCmd, revokeCmd)
	return clientCmd
}

func addClientRecord(net *state.Network, user, customID, serverID, inboundID, profile string, mtuOverride int, withPSK bool) (*state.Client, error) {
	id := customID
	if id == "" {
		if profile != "" {
			id = user + "-" + profile
		} else {
			id = user
		}
	}
	if existing, _ := net.FindClient(id); existing != nil {
		return nil, fmt.Errorf("client %q already exists", id)
	}

	allocIP, err := net.AllocateInboundIP(serverID, inboundID)
	if err != nil {
		return nil, err
	}
	allocIPv6, err := net.AllocateInboundIPv6(serverID, inboundID)
	if err != nil {
		return nil, err
	}
	priv, pub, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	psk := ""
	if withPSK {
		psk, err = crypto.GenerateRandomKey32()
		if err != nil {
			return nil, err
		}
	}

	mtu := mtuOverride
	if mtu <= 0 {
		mtu = inferClientMTU(net, serverID, inboundID, profile)
	}

	cl := state.Client{
		ID:           id,
		User:         user,
		Profile:      profile,
		ServerID:     serverID,
		InboundID:    inboundID,
		Address:      allocIP,
		AddressV6:    allocIPv6,
		MTU:          mtu,
		PrivateKey:   priv,
		PublicKey:    pub,
		PreSharedKey: psk,
		Revoked:      false,
	}
	net.Clients = append(net.Clients, cl)
	return &net.Clients[len(net.Clients)-1], nil
}

// inferClientMTU calculates a safe cascade client MTU by walking the full outbound detour chain
// (including 2-3+ hop chains and server_link target inbounds) and accounting for real WireGuard
// overhead (>= 60 bytes per hop) plus AWG 3.1 S4 and ContentPaddingAddition upper bounds.
func inferClientMTU(net *state.Network, serverID, inboundID, profile string) int {
	singleDefault := net.Defaults.ClientMTUSingleHop
	if singleDefault <= 0 {
		singleDefault = 1220
	}
	multiDefault := net.Defaults.ClientMTUMultiHop
	if multiDefault <= 0 {
		multiDefault = 1140
	}

	srv, _ := net.FindServer(serverID)
	if srv == nil {
		return singleDefault
	}
	inb, _ := srv.FindInbound(inboundID)

	inbExtra := 0
	if inb != nil {
		inbExtra = validator.AWGTransportExtra(inb.ObfuscationMode, inb.AWG, nil, nil)
	}

	var routedOB *state.Outbound
	for ri := range srv.Routes {
		rt := &srv.Routes[ri]
		if rt.InboundID != inboundID {
			continue
		}
		matched := false
		for _, p := range rt.MatchProfiles {
			if p == profile {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if rt.TargetOutbound != "direct" {
			routedOB, _ = srv.FindOutbound(rt.TargetOutbound)
		}
		break
	}

	mtu := singleDefault
	if routedOB != nil {
		// Build detour chain from outermost (root, no detour) to innermost (routedOB).
		var chain []*state.Outbound
		seen := make(map[string]bool)
		for cur := routedOB; cur != nil && !seen[cur.ID]; {
			seen[cur.ID] = true
			chain = append(chain, cur)
			if cur.Detour == "" {
				break
			}
			next, _ := srv.FindOutbound(cur.Detour)
			cur = next
		}
		// Reverse so chain[0] is the root outbound and chain[len-1] is routedOB.
		for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
			chain[i], chain[j] = chain[j], chain[i]
		}

		// Compute effective inner MTU walking from root outbound down to routedOB.
		effMTU := chain[0].MTU
		if effMTU <= 0 {
			effMTU = 1280
		}
		for i := 1; i < len(chain); i++ {
			hop := chain[i]
			hopOverhead := outboundHopOverhead(net, hop)
			effMTU -= hopOverhead
			if hop.MTU > 0 && hop.MTU < effMTU {
				effMTU = hop.MTU
			}
			if hop.Kind == state.OutboundKindServerLink {
				if tSrv, _ := net.FindServer(hop.TargetServerID); tSrv != nil {
					if tInb, _ := tSrv.FindInbound(hop.TargetInboundID); tInb != nil && tInb.MTU > 0 && tInb.MTU < effMTU {
						effMTU = tInb.MTU
					}
				}
			}
		}
		// If routedOB is a single-hop server_link (len(chain)==1), still respect target inbound MTU.
		if len(chain) == 1 && routedOB.Kind == state.OutboundKindServerLink {
			if tSrv, _ := net.FindServer(routedOB.TargetServerID); tSrv != nil {
				if tInb, _ := tSrv.FindInbound(routedOB.TargetInboundID); tInb != nil && tInb.MTU > 0 && tInb.MTU < effMTU {
					effMTU = tInb.MTU
				}
			}
		}

		// Client MTU must stay strictly below routedOB.MTU and leave full WireGuard + inbound AWG overhead.
		clientOverhead := validator.WireGuardBaseOverhead + inbExtra
		calcMTU := effMTU - clientOverhead
		if routedOB.MTU > 0 && calcMTU >= routedOB.MTU {
			calcMTU = routedOB.MTU - clientOverhead
		}

		pref := singleDefault
		if len(chain) > 1 || routedOB.Kind == state.OutboundKindServerLink {
			pref = multiDefault
		}
		if calcMTU < pref {
			mtu = calcMTU
		} else {
			mtu = pref
		}
	} else if inb != nil && inbExtra > 0 {
		if inb.MTU-inbExtra < mtu {
			mtu = inb.MTU - inbExtra
		}
	}

	if inb != nil && inb.MTU > 0 && mtu > inb.MTU {
		mtu = inb.MTU
	}
	if mtu < validator.MinSupportedMTU {
		mtu = validator.MinSupportedMTU
	}
	return mtu
}

func outboundHopOverhead(net *state.Network, ob *state.Outbound) int {
	return outboundHopOverheadWithCPA(net, ob, true)
}

func outboundHopOverheadWithCPA(net *state.Network, ob *state.Outbound, includeMaxCPA bool) int {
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
	var cliAWG *state.AWGClientConfig
	if includeMaxCPA {
		cliAWG = ob.AWGClient
	}
	return validator.AWGHopOverhead(ob.ObfuscationMode, srvAWG, cliAWG, nil)
}

func safeClientConfPath(outDir, clientID string) (string, error) {
	if !validator.IsValidID(clientID) {
		return "", fmt.Errorf("refusing unsafe client export filename for id %q", clientID)
	}
	return filepath.Join(outDir, clientID+".conf"), nil
}
