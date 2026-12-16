package cli

import (
	"fmt"

	"github.com/albrys-klanky/u-vpnet/internal/awg"
	"github.com/albrys-klanky/u-vpnet/internal/compiler"
	"github.com/spf13/cobra"
)

func (a *App) newProxyCmd() *cobra.Command {
	proxyCmd := &cobra.Command{
		Use:   "proxy",
		Short: "Compile u-sing-box server configurations",
	}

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
					return fmt.Errorf("redact rendered config for %s (refusing unredacted output): %w", serverID, err)
				}
				display = masked
			}
			_, err = a.Out.Write(display)
			return err
		},
	}
	renderCmd.Flags().StringVar(&outFile, "out", "", "Write full unredacted config JSON to file (0600)")
	proxyCmd.AddCommand(renderCmd)
	return proxyCmd
}
