package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
	"github.com/spf13/cobra"
)

func (a *App) newServerCmd() *cobra.Command {
	serverCmd := &cobra.Command{
		Use:   "server",
		Short: "Manage VPN servers in network.json and run Ubuntu LTS OS operations over pinned SSH",
	}

	// server add
	var host, user, keyPath, password, fingerprint, role, proxyJump, socks5 string
	var port int
	var probeOnAdd, savePassword bool
	addCmd := &cobra.Command{
		Use:   "add <id>",
		Short: "Register a server with pinned SSH SHA256 host key fingerprint",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			if existing, _ := netState.FindServer(id); existing != nil {
				return fmt.Errorf("server %q already exists", id)
			}

			storedPass := password
			if savePassword && storedPass == "" {
				p, err := a.promptSSHPassword(id, user, host)
				if err != nil {
					return err
				}
				storedPass = p
			}

			srv := state.Server{
				ID:   id,
				Role: role,
				Host: host,
				SSH: state.SSHConfig{
					Port:               port,
					User:               user,
					KeyPath:            keyPath,
					Password:           storedPass,
					HostKeyFingerprint: fingerprint,
					ProxyJump:          proxyJump,
					SOCKS5Proxy:        socks5,
				},
				Inbounds:  []state.Inbound{},
				Outbounds: []state.Outbound{},
				Routes:    []state.Route{},
			}

			var probeRes *ops.ServerProbe
			if probeOnAdd {
				ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
				defer cancel()
				r, err := a.dialServer(ctx, netState, &srv)
				if err != nil {
					return fmt.Errorf("SSH probe failed for %q: %w", id, err)
				}
				defer r.Close()
				probeRes, err = ops.ProbeServer(ctx, r)
				if err != nil {
					return err
				}
			}

			netState.Servers = append(netState.Servers, srv)
			if err := a.saveState(netState); err != nil {
				return err
			}
			if a.JSONOutput {
				return a.writeJSON(map[string]any{
					"id":          srv.ID,
					"host":        srv.Host,
					"role":        srv.Role,
					"ssh_port":    srv.SSH.Port,
					"ssh_user":    srv.SSH.User,
					"fingerprint": srv.SSH.HostKeyFingerprint,
					"probe":       probeRes,
				})
			}
			fmt.Fprintf(a.Out, "Added server %q (%s@%s:%d, fp=%s)\n",
				srv.ID, srv.SSH.User, srv.Host, srv.SSH.Port, srv.SSH.HostKeyFingerprint)
			if probeRes != nil {
				fmt.Fprintf(a.Out, "  OS: %s (%s, kernel %s, ubuntu_lts=%v, amd64=%v)\n",
					probeRes.OSPrettyName, probeRes.Arch, probeRes.Kernel, probeRes.IsUbuntuLTS, probeRes.IsAMD64)
			}
			return nil
		},
	}
	addCmd.Flags().StringVar(&host, "host", "", "Server IP or hostname (required)")
	addCmd.Flags().IntVar(&port, "port", 22, "SSH port")
	addCmd.Flags().StringVar(&user, "user", "ubuntu", "SSH username")
	addCmd.Flags().StringVar(&keyPath, "key-path", "", "Path to SSH private key (optional if using ssh-agent or password)")
	addCmd.Flags().StringVar(&password, "password", "", "Optional SSH password stored in network.json (EXPOSED in ps/shell history; prefer --save-password, --ask-pass, or UVPNET_SSH_PASSWORD)")
	addCmd.Flags().BoolVar(&savePassword, "save-password", false, "Prompt interactively for SSH password (no echo) and store it in network.json")
	addCmd.Flags().StringVar(&fingerprint, "fingerprint", "", "Pinned SSH host key fingerprint SHA256:... (required)")
	addCmd.Flags().StringVar(&role, "role", "", "Optional logical role (e.g. entry, exit, relay)")
	addCmd.Flags().StringVar(&proxyJump, "proxy-jump", "", "Optional bastion server ID from network.json")
	addCmd.Flags().StringVar(&socks5, "socks5", "", "Optional SOCKS5 proxy address (e.g. socks5://127.0.0.1:1080)")
	addCmd.Flags().BoolVar(&probeOnAdd, "probe", false, "Connect via SSH and verify OS/arch before saving")
	_ = addCmd.MarkFlagRequired("host")
	_ = addCmd.MarkFlagRequired("fingerprint")

	// server list
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List registered servers",
		RunE: func(cmd *cobra.Command, args []string) error {
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			if a.JSONOutput {
				if !a.ShowSecrets {
					return a.writeJSON(redactServersForJSON(netState.Servers))
				}
				return a.writeJSON(netState.Servers)
			}
			if len(netState.Servers) == 0 {
				fmt.Fprintln(a.Out, "No servers registered.")
				return nil
			}
			for _, srv := range netState.Servers {
				fmt.Fprintf(a.Out, "%-14s role=%-8s %s@%s:%-5d in=%d out=%d routes=%d fp=%s\n",
					srv.ID, srv.Role, srv.SSH.User, srv.Host, srv.SSH.Port,
					len(srv.Inbounds), len(srv.Outbounds), len(srv.Routes), srv.SSH.HostKeyFingerprint)
			}
			return nil
		},
	}

	// server remove
	removeCmd := &cobra.Command{
		Use:   "remove <id>",
		Short: "Remove a server from network.json (fails if still referenced by links or clients)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			_, idx := netState.FindServer(id)
			if idx < 0 {
				return fmt.Errorf("server %q not found", id)
			}
			netState.Servers = append(netState.Servers[:idx], netState.Servers[idx+1:]...)
			if err := a.saveState(netState); err != nil {
				return err
			}
			fmt.Fprintf(a.Out, "Removed server %q\n", id)
			return nil
		},
	}

	// server status
	var statusAll bool
	statusCmd := &cobra.Command{
		Use:   "status [<id>]",
		Short: "Check OS, load, memory, disk, proxy service, and reboot status over SSH",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			targets, err := selectServers(netState, args, statusAll)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 60*time.Second)
			defer cancel()

			var results []*ops.ServerStatus
			for _, srv := range targets {
				r, err := a.dialServer(ctx, netState, srv)
				if err != nil {
					return fmt.Errorf("connect %q: %w", srv.ID, err)
				}
				st, err := ops.GetServerStatus(ctx, srv.ID, r)
				_ = r.Close()
				if err != nil {
					return err
				}
				results = append(results, st)
			}
			if a.JSONOutput {
				return a.writeJSON(results)
			}
			for _, st := range results {
				fmt.Fprintf(a.Out, "%s (%s): %s | kernel=%s | %s | load=%s | mem=%s | disk=%s | u-sing-box=%s | reboot_required=%v\n",
					st.ServerID, st.Host, st.OSPrettyName, st.Kernel, st.Uptime,
					st.LoadAvg, st.MemorySummary, st.DiskRootUsage, st.ProxyService, st.RebootRequired)
			}
			return nil
		},
	}
	statusCmd.Flags().BoolVar(&statusAll, "all", false, "Query all servers in network.json")

	// server updates (check / apply)
	updatesCmd := &cobra.Command{
		Use:   "updates",
		Short: "Check or apply Ubuntu LTS apt updates",
	}

	var checkAll bool
	updatesCheckCmd := &cobra.Command{
		Use:   "check [<id>]",
		Short: "Check available apt and security updates",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			targets, err := selectServers(netState, args, checkAll)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
			defer cancel()

			var results []*ops.UpdatesInfo
			for _, srv := range targets {
				r, err := a.dialServer(ctx, netState, srv)
				if err != nil {
					return fmt.Errorf("connect %q: %w", srv.ID, err)
				}
				info, err := ops.CheckUpdates(ctx, srv.ID, r)
				_ = r.Close()
				if err != nil {
					return err
				}
				results = append(results, info)
			}
			if a.JSONOutput {
				return a.writeJSON(results)
			}
			for _, info := range results {
				fmt.Fprintf(a.Out, "%s: %d upgradable (%d security), reboot_required=%v\n",
					info.ServerID, info.UpgradableCount, info.SecurityCount, info.RebootRequired)
			}
			return nil
		},
	}
	updatesCheckCmd.Flags().BoolVar(&checkAll, "all", false, "Check all servers")

	var autoReboot, autoRemove bool
	var applyWaitTimeout time.Duration
	updatesApplyCmd := &cobra.Command{
		Use:   "apply <id>",
		Short: "Apply Ubuntu LTS apt upgrades non-interactively",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID := args[0]
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := netState.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute)
			defer cancel()

			r, err := a.dialServer(ctx, netState, srv)
			if err != nil {
				return fmt.Errorf("connect %q: %w", srv.ID, err)
			}
			res, err := ops.ApplyUpdates(ctx, srv.ID, r, ops.ApplyUpdatesOptions{Autoremove: autoRemove})
			if err != nil {
				_ = r.Close()
				return err
			}
			if autoReboot && res.RebootRequired {
				if err := ops.RebootServer(ctx, srv.ID, r, func(dctx context.Context) (sshclient.Runner, error) {
					return a.dialServer(dctx, netState, srv)
				}, ops.RebootOptions{WaitTimeout: applyWaitTimeout}); err != nil {
					return err
				}
				res.Rebooted = true
			} else {
				_ = r.Close()
			}
			if a.JSONOutput {
				return a.writeJSON(res)
			}
			fmt.Fprintf(a.Out, "Applied updates on %s (reboot_required=%v, rebooted=%v)\n",
				res.ServerID, res.RebootRequired, res.Rebooted)
			return nil
		},
	}
	updatesApplyCmd.Flags().BoolVar(&autoReboot, "auto-reboot", false, "Reboot automatically if /var/run/reboot-required is present")
	updatesApplyCmd.Flags().BoolVar(&autoRemove, "autoremove", false, "Run apt-get -y autoremove after upgrade (opt-in)")
	updatesApplyCmd.Flags().DurationVar(&applyWaitTimeout, "wait-timeout", 5*time.Minute, "Max time to wait for server reboot if --auto-reboot triggers")

	updatesCmd.AddCommand(updatesCheckCmd, updatesApplyCmd)

	// server reboot
	var rebootWaitTimeout time.Duration
	rebootCmd := &cobra.Command{
		Use:   "reboot <id>",
		Short: "Reboot a server via sudo and wait for SSH to come back online",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID := args[0]
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := netState.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), rebootWaitTimeout+30*time.Second)
			defer cancel()

			r, err := a.dialServer(ctx, netState, srv)
			if err != nil {
				return fmt.Errorf("connect %q: %w", srv.ID, err)
			}
			opts := ops.RebootOptions{WaitTimeout: rebootWaitTimeout}
			if a.RebootOptsOverride != nil {
				opts = *a.RebootOptsOverride
			}
			if err := ops.RebootServer(ctx, srv.ID, r, func(dctx context.Context) (sshclient.Runner, error) {
				return a.dialServer(dctx, netState, srv)
			}, opts); err != nil {
				return err
			}
			if a.JSONOutput {
				return a.writeJSON(map[string]any{"server_id": srv.ID, "status": "rebooted"})
			}
			fmt.Fprintf(a.Out, "Server %s rebooted and is back online\n", srv.ID)
			return nil
		},
	}
	rebootCmd.Flags().DurationVar(&rebootWaitTimeout, "wait-timeout", 5*time.Minute, "Maximum time to wait for server to come back online")

	// server bootstrap-key
	var pubKeyPath, setKeyPath string
	var clearPassword bool
	bootstrapKeyCmd := &cobra.Command{
		Use:   "bootstrap-key <id>",
		Short: "Install a local SSH public key into ~/.ssh/authorized_keys on a server over pinned SSH",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID := args[0]
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := netState.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}
			expandedPub, err := expandCLIPath(pubKeyPath)
			if err != nil {
				return err
			}
			pubKeyBytes, err := os.ReadFile(expandedPub)
			if err != nil {
				return fmt.Errorf("read public key %q: %w", expandedPub, err)
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()

			r, err := a.dialServer(ctx, netState, srv)
			if err != nil {
				return fmt.Errorf("connect %q: %w", srv.ID, err)
			}
			keyFP, err := ops.BootstrapSSHKey(ctx, r, pubKeyBytes)
			_ = r.Close()
			if err != nil {
				return err
			}

			if clearPassword && setKeyPath != "" {
				expandedKey, err := expandCLIPath(setKeyPath)
				if err != nil {
					return err
				}
				if info, err := os.Stat(expandedKey); err != nil || info.IsDir() {
					return fmt.Errorf("refusing to clear stored password: --set-key-path %q is not a readable local file", setKeyPath)
				}
			}

			stateChanged := false
			passwordCleared := false
			if setKeyPath != "" {
				srv.SSH.KeyPath = setKeyPath
				stateChanged = true
			}
			if clearPassword && srv.SSH.Password != "" {
				srv.SSH.Password = ""
				passwordCleared = true
				stateChanged = true
			}
			if stateChanged {
				if err := a.saveState(netState); err != nil {
					return err
				}
			}

			if a.JSONOutput {
				return a.writeJSON(map[string]any{
					"server_id":        srv.ID,
					"key_fingerprint":  keyFP,
					"key_path":         srv.SSH.KeyPath,
					"password_saved":   srv.SSH.Password != "",
					"password_cleared": passwordCleared,
				})
			}
			fmt.Fprintf(a.Out, "Installed SSH public key (%s) on %s\n", keyFP, srv.ID)
			if setKeyPath != "" {
				fmt.Fprintf(a.Out, "  Updated ssh.key_path = %s\n", setKeyPath)
			}
			if passwordCleared {
				fmt.Fprintln(a.Out, "  Cleared stored ssh.password in network.json")
			}
			return nil
		},
	}
	bootstrapKeyCmd.Flags().StringVar(&pubKeyPath, "pub-key", "", "Path to OpenSSH public key file (e.g. ~/.ssh/id_ed25519.pub) (required)")
	bootstrapKeyCmd.Flags().StringVar(&setKeyPath, "set-key-path", "", "Optional path to corresponding private key to save as ssh.key_path in network.json")
	bootstrapKeyCmd.Flags().BoolVar(&clearPassword, "clear-password", false, "Clear any stored ssh.password in network.json after installing the key")
	_ = bootstrapKeyCmd.MarkFlagRequired("pub-key")

	// server probe-mtu
	var mtuTarget, mtuOutboundID string
	var mtuMin, mtuMax int
	var mtuIPv6, mtuApply, mtuUseTypical bool
	probeMTUCmd := &cobra.Command{
		Use:   "probe-mtu <id>",
		Short: "Actively measure Path MTU from a server using DF ping and optionally apply tunnel MTU",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID := args[0]
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			srv, _ := netState.FindServer(serverID)
			if srv == nil {
				return fmt.Errorf("server %q not found", serverID)
			}
			if mtuApply && mtuOutboundID == "" {
				return fmt.Errorf("--apply requires --outbound <id>")
			}
			if mtuUseTypical && !mtuApply {
				return fmt.Errorf("--use-typical requires --apply")
			}

			var ob *state.Outbound
			target := strings.TrimSpace(mtuTarget)
			if mtuOutboundID != "" {
				ob, _ = srv.FindOutbound(mtuOutboundID)
				if ob == nil {
					return fmt.Errorf("outbound %q not found on server %q", mtuOutboundID, srv.ID)
				}
				if target == "" {
					if ob.Kind == state.OutboundKindServerLink {
						tSrv, _ := netState.FindServer(ob.TargetServerID)
						if tSrv == nil {
							return fmt.Errorf("target server %q for outbound %q not found", ob.TargetServerID, ob.ID)
						}
						target = tSrv.Host
					} else if ob.Peer != nil && ob.Peer.Address != "" {
						target = ob.Peer.Address
					}
				}
			}
			if target == "" {
				if mtuIPv6 {
					target = "2606:4700:4700::1111"
				} else {
					target = "1.1.1.1"
				}
			} else if tSrv, _ := netState.FindServer(target); tSrv != nil {
				target = tSrv.Host
			}

			overheadWorst := validator.WireGuardBaseOverhead
			overheadTypical := validator.WireGuardBaseOverhead
			if ob != nil {
				overheadWorst = outboundHopOverhead(netState, ob)
				overheadTypical = outboundHopTypicalOverhead(netState, ob)
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), 45*time.Second)
			defer cancel()

			r, err := a.dialServer(ctx, netState, srv)
			if err != nil {
				return fmt.Errorf("connect %q: %w", srv.ID, err)
			}
			defer r.Close()

			res, err := ops.ProbePathMTU(ctx, r, target, ops.MTUProbeOptions{
				IPv6:            mtuIPv6,
				MinMTU:          mtuMin,
				MaxMTU:          mtuMax,
				OverheadWorst:   overheadWorst,
				OverheadTypical: overheadTypical,
			})
			if err != nil {
				return err
			}

			// If outbound detours through another tunnel, cap recommendation below the parent tunnel MTU.
			detourNote := ""
			if ob != nil && ob.Detour != "" {
				if parentOB, _ := srv.FindOutbound(ob.Detour); parentOB != nil && parentOB.MTU > 0 {
					detourNote = fmt.Sprintf("note: ping measured host underlay path; outbound detours through %q (MTU %d), so tunnel MTU is capped accordingly", parentOB.ID, parentOB.MTU)
					capWorst := parentOB.MTU - overheadWorst
					if res.RecommendedMTU > 0 && capWorst < res.RecommendedMTU {
						if capWorst < validator.MinSupportedMTU {
							res.RecommendedMTU = 0
							res.Warning = fmt.Sprintf("parent detour %q MTU %d minus worst-case overhead %d gives %d (< %d)", parentOB.ID, parentOB.MTU, overheadWorst, capWorst, validator.MinSupportedMTU)
						} else {
							res.RecommendedMTU = capWorst
						}
					}
					capTyp := parentOB.MTU - overheadTypical
					if res.TypicalMTU > 0 && capTyp < res.TypicalMTU {
						if capTyp < validator.MinSupportedMTU {
							res.TypicalMTU = 0
						} else {
							res.TypicalMTU = capTyp
						}
					}
				}
			}

			applied := false
			appliedMTU := 0
			if mtuApply && ob != nil {
				chosen := res.RecommendedMTU
				if mtuUseTypical && res.TypicalMTU > 0 {
					chosen = res.TypicalMTU
				}
				if chosen < validator.MinSupportedMTU {
					return fmt.Errorf("measured MTU %d is too low to apply safely (minimum %d)", chosen, validator.MinSupportedMTU)
				}
				ob.MTU = chosen
				if err := a.saveState(netState); err != nil {
					return err
				}
				applied = true
				appliedMTU = chosen
			}

			if a.JSONOutput {
				payload := map[string]any{
					"server_id":        srv.ID,
					"target_host":      res.TargetHost,
					"family":           res.Family,
					"path_mtu":         res.PathMTU,
					"probes":           res.Probes,
					"overhead_worst":   overheadWorst,
					"overhead_typical": overheadTypical,
					"recommended_mtu":  res.RecommendedMTU,
					"typical_mtu":      res.TypicalMTU,
					"applied":          applied,
				}
				if ob != nil {
					payload["outbound_id"] = ob.ID
				}
				if applied {
					payload["applied_mtu"] = appliedMTU
				}
				if res.Warning != "" {
					payload["warning"] = res.Warning
				}
				if detourNote != "" {
					payload["note"] = detourNote
				}
				return a.writeJSON(payload)
			}

			fmt.Fprintf(a.Out, "Path MTU from %s -> %s (%s): %d bytes (%d probes)\n",
				srv.ID, res.TargetHost, res.Family, res.PathMTU, res.Probes)
			if detourNote != "" {
				fmt.Fprintf(a.Out, "  %s\n", detourNote)
			}
			if res.RecommendedMTU > 0 {
				fmt.Fprintf(a.Out, "  Recommended tunnel MTU (worst-case overhead %d): %d\n", overheadWorst, res.RecommendedMTU)
			}
			if res.TypicalMTU > 0 && res.TypicalMTU != res.RecommendedMTU {
				fmt.Fprintf(a.Out, "  Typical tunnel MTU (no max CPA, overhead %d):     %d\n", overheadTypical, res.TypicalMTU)
			}
			if res.Warning != "" {
				fmt.Fprintf(a.Out, "  WARNING: %s\n", res.Warning)
			}
			if applied {
				fmt.Fprintf(a.Out, "  Applied MTU=%d to outbound %s/%s\n", appliedMTU, srv.ID, ob.ID)
			}
			return nil
		},
	}
	probeMTUCmd.Flags().StringVar(&mtuTarget, "to", "", "Target server ID, IP address, or hostname (defaults to outbound peer or 1.1.1.1)")
	probeMTUCmd.Flags().StringVar(&mtuOutboundID, "outbound", "", "Optional outbound ID on <id> to compute overhead and target for")
	probeMTUCmd.Flags().IntVar(&mtuMin, "min", 0, "Minimum MTU to probe (default 576 IPv4 / 1280 IPv6)")
	probeMTUCmd.Flags().IntVar(&mtuMax, "max", 1500, "Maximum MTU to probe")
	probeMTUCmd.Flags().BoolVar(&mtuIPv6, "ipv6", false, "Force ICMPv6 DF probing (-6)")
	probeMTUCmd.Flags().BoolVar(&mtuApply, "apply", false, "Save recommended MTU to --outbound in network.json (validated before write)")
	probeMTUCmd.Flags().BoolVar(&mtuUseTypical, "use-typical", false, "With --apply, use typical MTU (without max ContentPaddingAddition) instead of worst-case")

	serverCmd.AddCommand(addCmd, listCmd, removeCmd, statusCmd, updatesCmd, rebootCmd, bootstrapKeyCmd, probeMTUCmd)
	return serverCmd
}

func outboundHopTypicalOverhead(net *state.Network, ob *state.Outbound) int {
	return outboundHopOverheadWithCPA(net, ob, false)
}

func expandCLIPath(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for %q: %w", p, err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func selectServers(netState *state.Network, args []string, all bool) ([]*state.Server, error) {
	if all {
		if len(netState.Servers) == 0 {
			return nil, fmt.Errorf("no servers registered in network.json")
		}
		out := make([]*state.Server, len(netState.Servers))
		for i := range netState.Servers {
			out[i] = &netState.Servers[i]
		}
		return out, nil
	}
	if len(args) != 1 {
		return nil, fmt.Errorf("specify <server-id> or --all")
	}
	srv, _ := netState.FindServer(args[0])
	if srv == nil {
		return nil, fmt.Errorf("server %q not found", args[0])
	}
	return []*state.Server{srv}, nil
}

func redactServersForJSON(servers []state.Server) []state.Server {
	out := make([]state.Server, len(servers))
	for i, srv := range servers {
		cp := srv
		cp.SSH.Password = crypto.RedactSecret(srv.SSH.Password)
		if len(srv.Inbounds) > 0 {
			cp.Inbounds = make([]state.Inbound, len(srv.Inbounds))
			for j, inb := range srv.Inbounds {
				inbCopy := inb
				inbCopy.PrivateKey = crypto.RedactSecret(inb.PrivateKey)
				if inb.AWG != nil {
					awgCopy := *inb.AWG
					awgCopy.HeaderProtectionKey = crypto.RedactSecret(awgCopy.HeaderProtectionKey)
					inbCopy.AWG = &awgCopy
				}
				cp.Inbounds[j] = inbCopy
			}
		}
		if len(srv.Outbounds) > 0 {
			cp.Outbounds = make([]state.Outbound, len(srv.Outbounds))
			for j, ob := range srv.Outbounds {
				obCopy := ob
				obCopy.PrivateKey = crypto.RedactSecret(ob.PrivateKey)
				obCopy.PreSharedKey = crypto.RedactSecret(ob.PreSharedKey)
				if ob.Peer != nil {
					peerCopy := *ob.Peer
					peerCopy.PreSharedKey = crypto.RedactSecret(peerCopy.PreSharedKey)
					obCopy.Peer = &peerCopy
				}
				if ob.AWGServer != nil {
					awgCopy := *ob.AWGServer
					awgCopy.HeaderProtectionKey = crypto.RedactSecret(awgCopy.HeaderProtectionKey)
					obCopy.AWGServer = &awgCopy
				}
				if ob.WARPMeta != nil {
					wmCopy := *ob.WARPMeta
					wmCopy.AccountID = crypto.RedactSecret(wmCopy.AccountID)
					wmCopy.Token = crypto.RedactSecret(wmCopy.Token)
					obCopy.WARPMeta = &wmCopy
				}
				cp.Outbounds[j] = obCopy
			}
		}
		out[i] = cp
	}
	return out
}
