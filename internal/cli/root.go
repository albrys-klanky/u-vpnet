package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/binary"
	"github.com/albrys-klanky/u-vpnet/internal/compiler/usingbox"
	"github.com/albrys-klanky/u-vpnet/internal/graph"
	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type App struct {
	StatePath   string
	JSONOutput  bool
	ShowSecrets bool
	AskPass     bool

	Version string
	Commit  string

	Compiler         *usingbox.Compiler
	USingBoxProvider *binary.USingBoxProvider

	// Optional hooks for tests to override SSH dialing, reboot timings, remote proxy paths, or WARP API base URL.
	DialServerFunc          func(ctx context.Context, net *state.Network, srv *state.Server) (sshclient.Runner, error)
	ReadPasswordFunc        func(prompt string) (string, error)
	RebootOptsOverride      *ops.RebootOptions
	ProxyPathsOverride      *ops.ProxyPaths
	HealthcheckWaitOverride time.Duration
	WARPAPIBaseURL          string
	Passphrase              string
	SSHPassword             string

	stateWasEncrypted bool
	sshPassCache      map[string]string

	Out io.Writer
	Err io.Writer
}

func NewApp(version, commit string) *App {
	return &App{
		StatePath:        "network.json",
		Version:          version,
		Commit:           commit,
		Compiler:         usingbox.New(),
		USingBoxProvider: binary.NewUSingBoxProvider(),
		Out:              os.Stdout,
		Err:              os.Stderr,
	}
}

func (a *App) compiler() *usingbox.Compiler {
	if a.Compiler == nil {
		a.Compiler = usingbox.New()
	}
	return a.Compiler
}

func (a *App) promptSSHPassword(serverID, user, host string) (string, error) {
	if a.sshPassCache != nil {
		if cached, ok := a.sshPassCache[serverID]; ok {
			return cached, nil
		}
	}
	if a.SSHPassword != "" {
		return a.SSHPassword, nil
	}
	prompt := fmt.Sprintf("SSH password for %s (%s@%s): ", serverID, user, host)
	var pw string
	if a.ReadPasswordFunc != nil {
		var err error
		pw, err = a.ReadPasswordFunc(prompt)
		if err != nil {
			return "", err
		}
	} else {
		fd := int(os.Stdin.Fd())
		if !term.IsTerminal(fd) {
			return "", errors.New("--ask-pass requires an interactive TTY (or set UVPNET_SSH_PASSWORD / ssh.password)")
		}
		fmt.Fprint(a.Err, prompt)
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(a.Err)
		if err != nil {
			return "", fmt.Errorf("read SSH password: %w", err)
		}
		defer zeroSecretBytes(raw)
		pw = string(raw)
	}
	if pw == "" {
		return "", errors.New("SSH password cannot be empty")
	}
	if a.sshPassCache == nil {
		a.sshPassCache = make(map[string]string)
	}
	a.sshPassCache[serverID] = pw
	return pw, nil
}

func (a *App) dialServer(ctx context.Context, net *state.Network, srv *state.Server) (sshclient.Runner, error) {
	if a.DialServerFunc != nil {
		return a.DialServerFunc(ctx, net, srv)
	}
	dialOpts := sshclient.DialOptions{
		ServerID:     srv.ID,
		Password:     a.SSHPassword,
		JumpResolver: sshclient.NewJumpResolver(net),
	}
	if a.AskPass {
		pass, err := a.promptSSHPassword(srv.ID, srv.SSH.User, srv.Host)
		if err != nil {
			return nil, err
		}
		dialOpts.Password = pass
		dialOpts.PasswordResolver = func(serverID, user, host string, _ state.SSHConfig) (string, error) {
			return a.promptSSHPassword(serverID, user, host)
		}
	}
	return sshclient.Dial(ctx, srv.Host, srv.SSH, dialOpts)
}

func (a *App) NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "u-vpnet",
		Short:         "Declarative CLI for managing VPN server networks over u-sing-box",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       fmt.Sprintf("%s (%s)", a.Version, a.Commit),
	}
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&a.StatePath, "state", "network.json", "Path to network.json state file")
	pf.BoolVar(&a.JSONOutput, "json", false, "Emit machine-readable JSON output")
	pf.BoolVar(&a.ShowSecrets, "show-secrets", false, "Show private keys and secrets in stdout/diff (redacted by default)")
	pf.BoolVar(&a.AskPass, "ask-pass", false, "Prompt interactively for SSH password (no echo)")

	root.AddCommand(
		a.newInitCmd(),
		a.newValidateCmd(),
		a.newGraphCmd(),
		a.newDoctorCmd(),
		a.newServerCmd(),
		a.newInboundCmd(),
		a.newOutboundCmd(),
		a.newRouteCmd(),
		a.newClientCmd(),
		a.newProxyCmd(),
		a.newStateCmd(),
	)

	return root
}

func (a *App) loadState() (*state.Network, error) {
	net, wasEnc, pass, err := state.LoadWithPassphraseFunc(a.StatePath, func() (string, error) {
		return a.resolvePassphrase(false)
	})
	if err != nil {
		return nil, err
	}
	a.stateWasEncrypted = wasEnc
	if wasEnc {
		a.Passphrase = pass
	}
	return net, nil
}

func (a *App) saveState(net *state.Network) error {
	return state.SaveWithPassphrase(a.StatePath, net, func(n *state.Network) error {
		return validator.Validate(n).Err()
	}, a.Passphrase, a.stateWasEncrypted)
}

func (a *App) writeJSON(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (a *App) newInitCmd() *cobra.Command {
	var name string
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize a new network.json state file",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !force {
				if _, err := os.Stat(a.StatePath); err == nil {
					return fmt.Errorf("state file %q already exists (use --force to overwrite)", a.StatePath)
				}
			}
			net := state.NewNetwork(name, state.EngineTypeUSingBox)
			if err := a.saveState(net); err != nil {
				return err
			}
			if a.JSONOutput {
				return a.writeJSON(map[string]any{
					"status":       "initialized",
					"state_path":   a.StatePath,
					"network_name": net.NetworkName,
					"engine":       net.Engine.Type,
				})
			}
			fmt.Fprintf(a.Out, "Initialized %s (network=%q, engine=%s)\n", a.StatePath, net.NetworkName, net.Engine.Type)
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "main-vpn", "Logical network name")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing state file")
	return cmd
}

func (a *App) newValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate",
		Short: "Validate network.json against all graph, AWG 3.1, IPAM, and cascade MTU invariants",
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			res := validator.Validate(net)
			if a.JSONOutput {
				_ = a.writeJSON(res)
				if res.HasErrors() {
					return errors.New("validation failed")
				}
				return nil
			}
			if len(res.Issues) == 0 {
				fmt.Fprintf(a.Out, "OK: %s is valid (%d servers, %d clients, 0 issues)\n",
					a.StatePath, len(net.Servers), len(net.Clients))
				return nil
			}
			for _, iss := range res.Issues {
				fmt.Fprintln(a.Out, iss.String())
			}
			return res.Err()
		},
	}
}

func (a *App) newGraphCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "graph",
		Short: "Render the VPN network topology (ascii or Graphviz dot)",
		RunE: func(cmd *cobra.Command, args []string) error {
			net, err := a.loadState()
			if err != nil {
				return err
			}
			switch strings.ToLower(format) {
			case "ascii", "":
				fmt.Fprint(a.Out, graph.RenderASCII(net))
			case "dot":
				fmt.Fprint(a.Out, graph.RenderDOT(net))
			default:
				return fmt.Errorf("unsupported graph format %q (supported: ascii, dot)", format)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "ascii", "Output format: ascii or dot")
	return cmd
}
