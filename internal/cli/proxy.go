package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/binary"
	"github.com/albrys-klanky/u-vpnet/internal/compiler"
	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/spf13/cobra"
)

func (a *App) newProxyCmd() *cobra.Command {
	proxyCmd := &cobra.Command{
		Use:   "proxy",
		Short: "Compile, deploy, diff, and safely sync u-sing-box server configurations",
	}

	// proxy render
	var outFile string
	renderCmd := &cobra.Command{
		Use:   "render <server-id>",
		Short: "Deterministically compile u-sing-box JSON config for a server (secrets masked on stdout unless --show-secrets)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			serverID := args[0]
			net, err := a.loadState()
			if err != nil {
				return err
			}
			comp, err := a.Registry.ForNetwork(net)
			if err != nil {
				return err
			}
			raw, err := comp.CompileServer(net, serverID)
			if err != nil {
				return err
			}

			if outFile != "" {
				if err := awg.WriteSecretFile0600(outFile, raw); err != nil {
					return fmt.Errorf("write %q: %w", outFile, err)
				}
				fmt.Fprintf(a.Out, "Rendered %s (%d bytes, 0600)\n", outFile, len(raw))
				return nil
			}

			display := raw
			if !a.ShowSecrets {
				masked, err := compiler.RedactConfigJSON(raw)
				if err != nil {
					return fmt.Errorf("redact rendered config: %w", err)
				}
				display = masked
			}
			_, err = a.Out.Write(display)
			return err
		},
	}
	renderCmd.Flags().StringVar(&outFile, "out", "", "Write full unredacted config JSON to file (0600)")

	// proxy deploy
	var binaryPath, releaseTag string
	var skipUFW, applySysctl, allowBuild bool
	deployCmd := &cobra.Command{
		Use:   "deploy <server-id>",
		Short: "Install u-sing-box binary, hardened systemd unit, optional ufw/sysctl, and sync initial config",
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
			comp, err := a.Registry.ForNetwork(netState)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Minute)
			defer cancel()

			provider := a.BinaryProvider
			if provider == nil {
				provider = binary.NewUSingBoxProvider()
			}
			art, err := provider.Resolve(ctx, binary.LinuxAMD64, binary.ResolveOptions{
				LocalBinary: binaryPath,
				Commit:      netState.Engine.Commit,
				Ref:         netState.Engine.Ref,
				ReleaseTag:  releaseTag,
				AllowBuild:  allowBuild,
			})
			if err != nil {
				return err
			}

			r, err := a.dialServer(ctx, netState, srv)
			if err != nil {
				return fmt.Errorf("connect %q: %w", srv.ID, err)
			}
			defer r.Close()

			depOpts := ops.DeployOptions{
				Artifact:        art,
				SkipUFW:         skipUFW,
				ApplySysctl:     applySysctl,
				HealthcheckWait: a.healthcheckWait(),
				Paths:           a.proxyPaths(),
			}
			res, err := ops.DeployProxy(ctx, netState, srv.ID, comp, r, depOpts)
			if err != nil {
				return err
			}
			if a.JSONOutput {
				return a.writeJSON(res)
			}
			fmt.Fprintf(a.Out, "Deployed u-sing-box to %s (source=%s, sha256=%s, ufw=%v, sysctl=%v, service=%s)\n",
				res.ServerID, res.BinarySource, shortHash(res.BinarySHA256), res.UFWConfigured, res.SysctlApplied, res.SyncResult.ServiceState)
			return nil
		},
	}
	deployCmd.Flags().StringVar(&binaryPath, "binary", "", "Path to prebuilt Linux amd64 u-sing-box binary")
	deployCmd.Flags().StringVar(&releaseTag, "release", "", "GitHub release tag to download (defaults to latest)")
	deployCmd.Flags().BoolVar(&skipUFW, "skip-ufw", false, "Do not add inbound UDP ports to ufw")
	deployCmd.Flags().BoolVar(&applySysctl, "sysctl", false, "Apply /etc/sysctl.d/99-awgmesh-udp.conf UDP buffer tuning")
	deployCmd.Flags().BoolVar(&allowBuild, "allow-build", true, "Allow local Go cross-compilation fallback if no GitHub Release exists")

	// proxy diff
	var diffAll bool
	diffCmd := &cobra.Command{
		Use:   "diff [<server-id>]",
		Short: "Detect configuration drift between network.json and remote server (secrets masked unless --show-secrets)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			targets, err := selectServers(netState, args, diffAll)
			if err != nil {
				return err
			}
			comp, err := a.Registry.ForNetwork(netState)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
			defer cancel()

			var results []*ops.DiffResult
			for _, srv := range targets {
				r, err := a.dialServer(ctx, netState, srv)
				if err != nil {
					return fmt.Errorf("connect %q: %w", srv.ID, err)
				}
				d, err := ops.DiffProxy(ctx, netState, srv.ID, comp, r, a.ShowSecrets, a.proxyPaths())
				_ = r.Close()
				if err != nil {
					return err
				}
				results = append(results, d)
			}
			if a.JSONOutput {
				return a.writeJSON(results)
			}
			for _, d := range results {
				if d.InSync {
					fmt.Fprintf(a.Out, "%s: IN SYNC (sha256=%s)\n", d.ServerID, shortHash(d.LocalSHA256))
				} else {
					rem := "<missing>"
					if d.RemoteSHA256 != "" {
						rem = shortHash(d.RemoteSHA256)
					}
					fmt.Fprintf(a.Out, "%s: DRIFT (remote=%s local=%s)\n%s\n",
						d.ServerID, rem, shortHash(d.LocalSHA256), d.UnifiedDiff)
				}
			}
			return nil
		},
	}
	diffCmd.Flags().BoolVar(&diffAll, "all", false, "Diff all servers in network.json")

	// proxy sync
	var syncAll, syncForce bool
	syncCmd := &cobra.Command{
		Use:   "sync [<server-id>]",
		Short: "Idempotently sync compiled config with remote check, backup, healthcheck, and auto-rollback",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			netState, err := a.loadState()
			if err != nil {
				return err
			}
			targets, err := selectServers(netState, args, syncAll)
			if err != nil {
				return err
			}
			comp, err := a.Registry.ForNetwork(netState)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
			defer cancel()

			var results []*ops.SyncResult
			for _, srv := range targets {
				r, err := a.dialServer(ctx, netState, srv)
				if err != nil {
					return fmt.Errorf("connect %q: %w", srv.ID, err)
				}
				res, err := ops.SyncProxy(ctx, netState, srv.ID, comp, r, ops.SyncOptions{
					Force:           syncForce,
					HealthcheckWait: a.healthcheckWait(),
					Paths:           a.proxyPaths(),
				})
				_ = r.Close()
				if err != nil {
					return err
				}
				results = append(results, res)
			}
			if a.JSONOutput {
				return a.writeJSON(results)
			}
			for _, res := range results {
				status := "unchanged"
				if res.Changed {
					status = "updated"
				}
				fmt.Fprintf(a.Out, "%s: %s (sha256=%s, service=%s)\n",
					res.ServerID, status, shortHash(res.LocalSHA256), res.ServiceState)
			}
			return nil
		},
	}
	syncCmd.Flags().BoolVar(&syncAll, "all", false, "Sync all servers in network.json")
	syncCmd.Flags().BoolVar(&syncForce, "force", false, "Force upload & restart even if SHA-256 matches")

	proxyCmd.AddCommand(renderCmd, deployCmd, diffCmd, syncCmd)
	return proxyCmd
}

func (a *App) proxyPaths() ops.ProxyPaths {
	if a.ProxyPathsOverride != nil {
		return *a.ProxyPathsOverride
	}
	return ops.ProxyPaths{}
}

func (a *App) healthcheckWait() time.Duration {
	if a.HealthcheckWaitOverride > 0 {
		return a.HealthcheckWaitOverride
	}
	return 2 * time.Second
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
