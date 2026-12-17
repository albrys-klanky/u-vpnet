package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
)

const KeySize = 32

// GenerateKeyPair generates a WireGuard/AmneziaWG X25519 private/public key pair in Base64.
func GenerateKeyPair() (privateKeyB64, publicKeyB64 string, err error) {
	var priv [KeySize]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	// Clamp per RFC 7748 / WireGuard specification.
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("derive x25519 public key: %w", err)
	}

	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub),
		nil
}

// PublicKeyFromPrivate derives the Base64 X25519 public key from a Base64 private key.
func PublicKeyFromPrivate(privateKeyB64 string) (string, error) {
	priv, err := DecodeKey32(privateKeyB64)
	if err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("derive x25519 public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// GenerateRandomKey32 generates a non-zero 32-byte random Base64 key
// (suitable for PreSharedKey or AWG 3.1 HeaderProtectionKey).
func GenerateRandomKey32() (string, error) {
	var key [KeySize]byte
	for attempts := 0; attempts < 5; attempts++ {
		if _, err := rand.Read(key[:]); err != nil {
			return "", fmt.Errorf("read random bytes: %w", err)
		}
		if !isAllZero(key[:]) {
			return base64.StdEncoding.EncodeToString(key[:]), nil
		}
	}
	return "", errors.New("failed to generate non-zero random key")
}

// DecodeKey32 decodes and validates a standard Base64 32-byte non-zero key.
func DecodeKey32(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	if len(raw) != KeySize {
		return nil, fmt.Errorf("expected %d bytes, got %d", KeySize, len(raw))
	}
	if isAllZero(raw) {
		return nil, errors.New("key must not be all zeros")
	}
	return raw, nil
}

// ValidateKey32 verifies that a string is a valid non-zero 32-byte Base64 key.
func ValidateKey32(b64 string) error {
	_, err := DecodeKey32(b64)
	return err
}

// SHA256Hex returns the lowercase hex-encoded SHA-256 hash of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ValidateSSHHostFingerprint validates an OpenSSH SHA-256 host key fingerprint
// of the form "SHA256:<43-char-unpadded-base64>".
func ValidateSSHHostFingerprint(fp string) error {
	if !strings.HasPrefix(fp, "SHA256:") {
		return errors.New("fingerprint must start with \"SHA256:\"")
	}
	encoded := strings.TrimPrefix(fp, "SHA256:")
	if encoded == "" {
		return errors.New("fingerprint payload is empty")
	}
	if strings.Contains(encoded, "=") {
		return errors.New("OpenSSH SHA256 fingerprint must use unpadded base64 (no '=')")
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("invalid base64 in fingerprint: %w", err)
	}
	if len(raw) != sha256.Size {
		return fmt.Errorf("fingerprint must decode to %d bytes, got %d", sha256.Size, len(raw))
	}
	return nil
}

// DecodeWARPClientID decodes a Cloudflare WARP Base64 client_id into 3 reserved bytes.
func DecodeWARPClientID(clientID string) ([]uint8, error) {
	trimmed := strings.TrimSpace(clientID)
	if trimmed == "" {
		return nil, errors.New("client_id is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("decode client_id base64: %w", err)
		}
	}
	if len(raw) != 3 {
		return nil, fmt.Errorf("client_id must decode to 3 bytes, got %d", len(raw))
	}
	return []uint8{raw[0], raw[1], raw[2]}, nil
}

// RedactSecret replaces non-empty secret values with a fixed placeholder.
func RedactSecret(s string) string {
	if s == "" {
		return ""
	}
	return "<redacted>"
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
