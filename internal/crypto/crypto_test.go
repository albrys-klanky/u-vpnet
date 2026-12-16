package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestGenerateKeyPairAndDerive(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := ValidateKey32(priv); err != nil {
		t.Fatalf("ValidateKey32(priv): %v", err)
	}
	if err := ValidateKey32(pub); err != nil {
		t.Fatalf("ValidateKey32(pub): %v", err)
	}
	derived, err := PublicKeyFromPrivate(priv)
	if err != nil {
		t.Fatalf("PublicKeyFromPrivate: %v", err)
	}
	if derived != pub {
		t.Fatalf("derived pubkey %q != %q", derived, pub)
	}
}

func TestValidateKey32RejectsZeroAndShort(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := ValidateKey32(zero); err == nil {
		t.Fatal("expected zero key to be rejected")
	}
	short := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	if err := ValidateKey32(short); err == nil {
		t.Fatal("expected short key to be rejected")
	}
}

func TestValidateSSHHostFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("test-host-key"))
	valid := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	if err := ValidateSSHHostFingerprint(valid); err != nil {
		t.Fatalf("expected valid fingerprint %q, got %v", valid, err)
	}

	padded := "SHA256:" + base64.StdEncoding.EncodeToString(sum[:])
	if err := ValidateSSHHostFingerprint(padded); err == nil {
		t.Fatalf("expected padded fingerprint %q to be rejected", padded)
	}

	for _, bad := range []string{"", "MD5:aa:bb", "SHA256:", "SHA256:not-valid-base64!!!", "SHA256:AAAA"} {
		if err := ValidateSSHHostFingerprint(bad); err == nil {
			t.Errorf("expected %q to fail validation", bad)
		}
	}
}

func TestDecodeWARPClientID(t *testing.T) {
	got, err := DecodeWARPClientID("4fPZ")
	if err != nil {
		t.Fatalf("DecodeWARPClientID: %v", err)
	}
	want := []uint8{225, 243, 217}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("got %v, want %v", got, want)
	}

	if _, err := DecodeWARPClientID("AAAA=="); err == nil {
		t.Fatal("expected invalid length client_id to fail")
	}
}

func TestRedactSecret(t *testing.T) {
	if RedactSecret("") != "" {
		t.Fatal("empty secret should remain empty")
	}
	if !strings.Contains(RedactSecret("supersecret"), "redacted") {
		t.Fatal("secret should be redacted")
	}
}
