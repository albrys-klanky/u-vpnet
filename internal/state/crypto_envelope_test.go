package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptedStateEnvelopeRoundTripAndTamperRejection(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "network.json")

	net := NewNetwork("secret-mesh", EngineTypeUSingBox)
	if err := Save(path, net, nil); err != nil {
		t.Fatalf("Save plaintext: %v", err)
	}

	// Create a pre-existing plaintext .bak to ensure EncryptFile removes it cleanly.
	if err := os.WriteFile(path+".bak", []byte(`{"network_name":"secret-mesh"}`), 0o600); err != nil {
		t.Fatalf("seed .bak: %v", err)
	}

	// Encrypt in-place
	pass := "correct-horse-battery-staple"
	if err := EncryptFile(path, pass, nil); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}

	// Plaintext .bak must not survive encryption.
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("expected plaintext .bak to be removed after EncryptFile, err=%v", err)
	}

	// Verify file on disk is 0600 and does not contain plaintext network name
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 encrypted state file, err=%v mode=%v", err, info.Mode())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "secret-mesh") {
		t.Fatal("plaintext leaked into encrypted state file!")
	}
	if !IsEncryptedBytes(raw) {
		t.Fatal("expected IsEncryptedBytes=true")
	}

	// Loading without passphrase fails cleanly with ErrPassphraseRequired
	if _, err := Load(path); err == nil {
		t.Fatal("expected Load without passphrase to fail on encrypted file")
	}

	// Loading with wrong passphrase fails
	if _, _, err := LoadWithPassphrase(path, "wrong-passphrase"); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}

	// Loading with correct passphrase succeeds
	loaded, wasEnc, err := LoadWithPassphrase(path, pass)
	if err != nil || !wasEnc || loaded.NetworkName != "secret-mesh" {
		t.Fatalf("LoadWithPassphrase: loaded=%+v wasEnc=%v err=%v", loaded, wasEnc, err)
	}

	// Tampering with ciphertext is detected by AES-GCM tag
	tampered := strings.Replace(string(raw), `"ciphertext": "`, `"ciphertext": "AAAA`, 1)
	if _, err := DecryptBytes([]byte(tampered), pass); err == nil {
		t.Fatal("expected tampered ciphertext to fail authentication")
	}

	// Decrypt back to plaintext
	if err := DecryptFile(path, pass); err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	loadedPlain, err := Load(path)
	if err != nil || loadedPlain.NetworkName != "secret-mesh" {
		t.Fatalf("Load decrypted: %+v err=%v", loadedPlain, err)
	}
}

func TestDecryptBytesRejectsExcessiveArgon2Params(t *testing.T) {
	cases := []struct {
		name string
		env  string
	}{
		{
			name: "huge memory",
			env:  `{"uvpnet_encrypted":true,"format_version":1,"kdf":"argon2id","kdf_params":{"time":3,"memory_kib":99999999,"threads":4},"cipher":"aes-256-gcm","salt":"AAAAAAAAAAAAAAAAAAAAAA==","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA"}`,
		},
		{
			name: "huge time",
			env:  `{"uvpnet_encrypted":true,"format_version":1,"kdf":"argon2id","kdf_params":{"time":999,"memory_kib":65536,"threads":4},"cipher":"aes-256-gcm","salt":"AAAAAAAAAAAAAAAAAAAAAA==","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA"}`,
		},
		{
			name: "huge threads",
			env:  `{"uvpnet_encrypted":true,"format_version":1,"kdf":"argon2id","kdf_params":{"time":3,"memory_kib":65536,"threads":64},"cipher":"aes-256-gcm","salt":"AAAAAAAAAAAAAAAAAAAAAA==","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA"}`,
		},
		{
			name: "short salt",
			env:  `{"uvpnet_encrypted":true,"format_version":1,"kdf":"argon2id","kdf_params":{"time":3,"memory_kib":65536,"threads":4},"cipher":"aes-256-gcm","salt":"AAAA","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecryptBytes([]byte(tc.env), "pass"); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
