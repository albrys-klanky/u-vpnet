package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func zeroSecretBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (a *App) resolvePassphrase(confirm bool) (string, error) {
	if a.Passphrase != "" {
		return a.Passphrase, nil
	}
	if env := os.Getenv("AWGMESH_STATE_PASSPHRASE"); env != "" {
		return env, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", state.ErrPassphraseRequired
	}
	fmt.Fprint(a.Err, "Enter state passphrase: ")
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(a.Err)
	if err != nil {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	defer zeroSecretBytes(first)
	if len(first) == 0 {
		return "", errors.New("passphrase cannot be empty")
	}
	if confirm {
		fmt.Fprint(a.Err, "Confirm state passphrase: ")
		second, err := term.ReadPassword(fd)
		fmt.Fprintln(a.Err)
		if err != nil {
			return "", fmt.Errorf("confirm passphrase: %w", err)
		}
		defer zeroSecretBytes(second)
		if string(first) != string(second) {
			return "", errors.New("passphrases do not match")
		}
	}
	return string(first), nil
}

func (a *App) newStateCmd() *cobra.Command {
	stateCmd := &cobra.Command{
		Use:   "state",
		Short: "Encrypt or decrypt network.json at rest (Argon2id + AES-256-GCM)",
	}

	encryptCmd := &cobra.Command{
		Use:   "encrypt",
		Short: "Encrypt network.json in-place using Argon2id + AES-256-GCM (0600, atomic)",
		RunE: func(cmd *cobra.Command, args []string) error {
			isEnc, err := state.IsEncryptedFile(a.StatePath)
			if err != nil {
				return fmt.Errorf("read %q: %w", a.StatePath, err)
			}
			if isEnc {
				return fmt.Errorf("state file %q is already encrypted", a.StatePath)
			}
			pass, err := a.resolvePassphrase(true)
			if err != nil {
				return err
			}
			if err := state.EncryptFile(a.StatePath, pass, func(n *state.Network) error {
				return validator.Validate(n).Err()
			}); err != nil {
				return err
			}
			if a.JSONOutput {
				return a.writeJSON(map[string]any{
					"state_path": a.StatePath,
					"encrypted":  true,
					"kdf":        "argon2id",
					"cipher":     "aes-256-gcm",
				})
			}
			fmt.Fprintf(a.Out, "Encrypted %s with Argon2id + AES-256-GCM (0600)\n", a.StatePath)
			return nil
		},
	}

	decryptCmd := &cobra.Command{
		Use:   "decrypt",
		Short: "Decrypt network.json in-place back to plaintext JSON (0600, atomic)",
		RunE: func(cmd *cobra.Command, args []string) error {
			isEnc, err := state.IsEncryptedFile(a.StatePath)
			if err != nil {
				return fmt.Errorf("read %q: %w", a.StatePath, err)
			}
			if !isEnc {
				return fmt.Errorf("state file %q is not encrypted", a.StatePath)
			}
			pass, err := a.resolvePassphrase(false)
			if err != nil {
				return err
			}
			if err := state.DecryptFile(a.StatePath, pass); err != nil {
				return err
			}
			if a.JSONOutput {
				return a.writeJSON(map[string]any{
					"state_path": a.StatePath,
					"encrypted":  false,
				})
			}
			fmt.Fprintf(a.Out, "Decrypted %s (0600)\n", a.StatePath)
			return nil
		},
	}

	stateCmd.AddCommand(encryptCmd, decryptCmd)
	return stateCmd
}
