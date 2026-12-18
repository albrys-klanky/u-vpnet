package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/spf13/cobra"
)

func (a *App) newDoctorCmd() *cobra.Command {
	var serverFilter string
	var checkAll bool
	var checkWARP bool

	cmd := &cobra.Command{
		Use:     "doctor",
		Aliases: []string{"diagnose"},
		Short:   "Diagnose network.json invariants offline by default; pass --server <id> or --all for live SSH checks",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if serverFilter != "" && checkAll {
				return errors.New("specify either --server <id> or --all, not both")
			}
			if checkWARP && serverFilter == "" && !checkAll {
				return errors.New("--check-warp requires --server <id> or --all")
			}

			netState, err := a.loadState()
			if err != nil {
				return err
			}
			comp := a.compiler()

			report := ops.DiagnoseState(netState, comp)

			if serverFilter != "" || checkAll {
				var targets []*state.Server
				if serverFilter != "" {
					srv, _ := netState.FindServer(serverFilter)
					if srv == nil {
						return fmt.Errorf("server %q not found", serverFilter)
					}
					targets = []*state.Server{srv}
				} else {
					for i := range netState.Servers {
						targets = append(targets, &netState.Servers[i])
					}
				}

				ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
				defer cancel()

				for _, srv := range targets {
					r, err := a.dialServer(ctx, netState, srv)
					if err != nil {
						report.Add(srv.ID, "ssh_connect", ops.CheckFail, err.Error())
						continue
					}
					srvRep := ops.DiagnoseServer(ctx, netState, srv.ID, comp, r, ops.DiagnoseOptions{
						Paths:     a.proxyPaths(),
						CheckWARP: checkWARP,
					})
					_ = r.Close()
					for _, c := range srvRep.Checks {
						report.Add(c.Scope, c.Name, c.Status, c.Detail)
					}
				}
			}

			if a.JSONOutput {
				_ = a.writeJSON(report)
				if !report.OK {
					return errors.New("doctor detected failing checks")
				}
				return nil
			}

			for _, c := range report.Checks {
				tag := strings.ToUpper(string(c.Status))
				fmt.Fprintf(a.Out, "[%-4s] %-14s %-20s %s\n", tag, c.Scope, c.Name, c.Detail)
			}
			if !report.OK {
				return errors.New("doctor detected failing checks")
			}
			fmt.Fprintln(a.Out, "Doctor summary: ALL CHECKS PASSED")
			return nil
		},
	}

	cmd.Flags().StringVar(&serverFilter, "server", "", "Run live SSH diagnostics against one specific server ID")
	cmd.Flags().BoolVar(&checkAll, "all", false, "Run live SSH diagnostics against all servers in network.json")
	cmd.Flags().BoolVar(&checkWARP, "check-warp", false, "Opt in to remote ICMP ping checks against WARP endpoints (requires --server or --all)")
	return cmd
}
