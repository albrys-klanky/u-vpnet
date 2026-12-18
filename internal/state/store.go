package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Load reads and parses plaintext network.json.
// If the file is encrypted, it returns ErrPassphraseRequired (use LoadWithPassphrase).
func Load(path string) (*Network, error) {
	net, _, err := LoadWithPassphrase(path, "")
	return net, err
}

// LoadWithPassphrase reads network.json, transparently decrypting it if encrypted.
// Returns (network, wasEncrypted, err).
func LoadWithPassphrase(path, passphrase string) (*Network, bool, error) {
	net, wasEnc, _, err := LoadWithPassphraseFunc(path, func() (string, error) {
		return passphrase, nil
	})
	return net, wasEnc, err
}

// LoadWithPassphraseFunc reads network.json once and invokes getPassphrase only if the file is encrypted.
// Returns (network, wasEncrypted, resolvedPassphrase, err).
func LoadWithPassphraseFunc(path string, getPassphrase func() (string, error)) (*Network, bool, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, "", fmt.Errorf("read state file %q: %w", path, err)
	}
	defer zeroBytes(raw)

	encrypted := IsEncryptedBytes(raw)
	payload := raw
	pass := ""
	if encrypted {
		if getPassphrase == nil {
			return nil, true, "", ErrPassphraseRequired
		}
		pass, err = getPassphrase()
		if err != nil {
			return nil, true, "", err
		}
		pt, err := DecryptBytes(raw, pass)
		if err != nil {
			return nil, true, "", err
		}
		defer zeroBytes(pt)
		payload = pt
	}

	net, err := parseNetworkBytes(payload)
	if err != nil {
		return nil, encrypted, "", fmt.Errorf("parse state JSON %q: %w", path, err)
	}
	return net, encrypted, pass, nil
}

func parseNetworkBytes(raw []byte) (*Network, error) {
	var net Network
	if err := json.Unmarshal(raw, &net); err != nil {
		return nil, err
	}
	if net.Servers == nil {
		net.Servers = []Server{}
	}
	if net.Clients == nil {
		net.Clients = []Client{}
	}
	return &net, nil
}

// Save validates (via validateFn) and atomically writes plaintext network.json with 0600 permissions.
// If an existing file is present, a backup is written to <path>.bak with 0600 permissions first.
func Save(path string, net *Network, validateFn func(*Network) error) error {
	return SaveWithPassphrase(path, net, validateFn, "", false)
}

// SaveWithPassphrase validates and atomically writes network.json (0600), encrypting with Argon2id + AES-256-GCM
// when encrypt is true.
func SaveWithPassphrase(path string, net *Network, validateFn func(*Network) error, passphrase string, encrypt bool) error {
	if net == nil {
		return errors.New("network state is nil")
	}
	if validateFn != nil {
		if err := validateFn(net); err != nil {
			return fmt.Errorf("state validation failed before save: %w", err)
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(net); err != nil {
		return fmt.Errorf("marshal state JSON: %w", err)
	}

	outBytes := buf.Bytes()
	if encrypt {
		encBytes, err := EncryptBytes(outBytes, passphrase)
		zeroBytes(outBytes)
		if err != nil {
			return err
		}
		outBytes = encBytes
	} else {
		defer zeroBytes(outBytes)
	}

	return atomicWriteFile0600(path, outBytes, true)
}

// atomicWriteFile0600 writes data to a temporary file in the same directory,
// sets mode 0600, fsyncs, creates a .bak copy if createBackup && target exists,
// and atomically renames the temp file over path.
func atomicWriteFile0600(path string, data []byte, createBackup bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state directory %q: %w", dir, err)
	}

	if createBackup {
		if existing, err := os.ReadFile(path); err == nil {
			bakPath := path + ".bak"
			if err := writeTempAndRename0600(dir, bakPath, existing); err != nil {
				return fmt.Errorf("create backup %q: %w", bakPath, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read existing state for backup: %w", err)
		}
	}

	return writeTempAndRename0600(dir, path, data)
}

func writeTempAndRename0600(dir, targetPath string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".u-vpnet-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file 0600: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("atomic rename %q -> %q: %w", tmpPath, targetPath, err)
	}
	cleanup = false

	// Enforce 0600 after rename as defense in depth.
	_ = os.Chmod(targetPath, 0o600)
	return nil
}
