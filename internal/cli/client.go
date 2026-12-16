package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/spf13/cobra"
)

func (a *App) newClientCmd() *cobra.Command {
	clientCmd := &cobra.Command{
		Use:   "client",
		Short: "Manage VPN end-user clients, AWG 3.1 .conf export, QR codes, and revocation",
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
				return a.writeJSON(map[string]any{
					"id":      cl.ID,
					"user":    cl.User,
					"profile": cl.Profile,
					"address": cl.Address,
					"mtu":     cl.MTU,
				})
			}
			fmt.Fprintf(a.Out, "Added client %q (user=%s, profile=%s, ip=%s, mtu=%d)\n",
				cl.ID, cl.User, cl.Profile, cl.Address, cl.MTU)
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
				fmt.Fprintf(a.Out, "%-20s user=%-10s profile=%-12s %s/%s ip=%-14s mtu=%d [%s]\n",
					cl.ID, cl.User, cl.Profile, cl.ServerID, cl.InboundID, cl.Address, cl.MTU, status)
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&filterUser, "user", "", "Filter by username")
	listCmd.Flags().StringVar(&filterServer, "server", "", "Filter by server ID")

	// client export
	var exportUser, outDir string
	var withQR bool
	exportCmd := &cobra.Command{
		Use:   "export [<client-id>]",
		Short: "Export AWG 3.1 client .conf file(s) (0600) and optional terminal/PNG QR codes",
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
					confPath := filepath.Join(outDir, cl.ID+".conf")
					if err := awg.WriteSecretFile0600(confPath, []byte(conf)); err != nil {
						return fmt.Errorf("write %q: %w", confPath, err)
					}
					fmt.Fprintf(a.Out, "Exported %s (0600)\n", confPath)
					if withQR {
						pngPath := filepath.Join(outDir, cl.ID+".png")
						if err := awg.WriteQRPNG(conf, pngPath, 512); err != nil {
							return err
						}
						fmt.Fprintf(a.Out, "Exported QR %s (0600)\n", pngPath)
					}
				} else {
					fmt.Fprintf(a.Out, "### %s.conf ###\n%s\n", cl.ID, conf)
					if withQR {
						qr, err := awg.RenderQRTerminal(conf)
						if err != nil {
							return err
						}
						fmt.Fprintln(a.Out, qr)
					}
				}
			}
			return nil
		},
	}
	exportCmd.Flags().StringVar(&exportUser, "user", "", "Export all active profiles for a user")
	exportCmd.Flags().StringVar(&outDir, "out-dir", "", "Write 0600 .conf (and .png if --qr) files into this directory")
	exportCmd.Flags().BoolVar(&withQR, "qr", false, "Also render QR code (terminal if no --out-dir, PNG if --out-dir)")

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

	clientCmd.AddCommand(addCmd, listCmd, exportCmd, revokeCmd)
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
		MTU:          mtu,
		PrivateKey:   priv,
		PublicKey:    pub,
		PreSharedKey: psk,
		Revoked:      false,
	}
	net.Clients = append(net.Clients, cl)
	return &net.Clients[len(net.Clients)-1], nil
}

func inferClientMTU(net *state.Network, serverID, inboundID, profile string) int {
	mtu := net.Defaults.ClientMTUSingleHop
	if mtu <= 0 {
		mtu = 1220
	}
	srv, _ := net.FindServer(serverID)
	if srv == nil {
		return mtu
	}
	for _, rt := range srv.Routes {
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
		if ob, _ := srv.FindOutbound(rt.TargetOutbound); ob != nil {
			if ob.Kind == state.OutboundKindServerLink || ob.Detour != "" {
				if net.Defaults.ClientMTUMultiHop > 0 {
					mtu = net.Defaults.ClientMTUMultiHop
				} else {
					mtu = 1140
				}
			}
			if mtu >= ob.MTU {
				mtu = ob.MTU - 40
			}
		}
		break
	}
	if inb, _ := srv.FindInbound(inboundID); inb != nil && mtu > inb.MTU {
		mtu = inb.MTU
	}
	return mtu
}
