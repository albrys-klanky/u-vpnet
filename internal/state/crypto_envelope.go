package state

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"
)

const (
	EncryptedFormatVersion = 1
	argon2Time             = 3
	argon2MemoryKiB        = 64 * 1024 // 64 MiB
	argon2Threads          = 4
	argon2KeyLen           = 32
	saltLen                = 16

	maxArgon2Time      = 20
	maxArgon2MemoryKiB = 1024 * 1024 // 1 GiB
	maxArgon2Threads   = 16
	minSaltLen         = 16
	maxSaltLen         = 64
)

// ErrPassphraseRequired is returned when loading an encrypted network.json without a passphrase.
var ErrPassphraseRequired = errors.New("network.json is encrypted; provide passphrase via UVPNET_STATE_PASSPHRASE or interactive prompt")

// EncryptedEnvelope wraps an encrypted network.json payload using Argon2id + AES-256-GCM.
type EncryptedEnvelope struct {
	Encrypted     bool         `json:"uvpnet_encrypted"`
	FormatVersion int          `json:"format_version"`
	KDF           string       `json:"kdf"`
	KDFParams     Argon2Params `json:"kdf_params"`
	Cipher        string       `json:"cipher"`
	Salt          string       `json:"salt"`
	Nonce         string       `json:"nonce"`
	Ciphertext    string       `json:"ciphertext"`
}

type Argon2Params struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
}

// IsEncryptedBytes checks whether raw bytes represent a u-vpnet encrypted state envelope.
func IsEncryptedBytes(raw []byte) bool {
	var probe struct {
		Encrypted bool `json:"uvpnet_encrypted"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	return probe.Encrypted
}

// IsEncryptedFile checks whether the state file at path is currently encrypted.
func IsEncryptedFile(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	return IsEncryptedBytes(raw), nil
}

// EncryptBytes encrypts plaintext JSON bytes using Argon2id + AES-256-GCM.
func EncryptBytes(plaintext []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	key := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	aad := envelopeAAD(EncryptedFormatVersion, argon2Time, argon2MemoryKiB, argon2Threads, salt)
	ct := gcm.Seal(nil, nonce, plaintext, aad)

	env := EncryptedEnvelope{
		Encrypted:     true,
		FormatVersion: EncryptedFormatVersion,
		KDF:           "argon2id",
		KDFParams: Argon2Params{
			Time:    argon2Time,
			Memory:  argon2MemoryKiB,
			Threads: argon2Threads,
		},
		Cipher:     "aes-256-gcm",
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(env); err != nil {
		return nil, fmt.Errorf("marshal encrypted envelope: %w", err)
	}
	return buf.Bytes(), nil
}

// DecryptBytes authenticates and decrypts a u-vpnet encrypted state envelope.
func DecryptBytes(raw []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrPassphraseRequired
	}
	var env EncryptedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse encrypted envelope: %w", err)
	}
	if !env.Encrypted || env.FormatVersion != EncryptedFormatVersion {
		return nil, fmt.Errorf("unsupported encrypted state format version %d", env.FormatVersion)
	}
	if env.KDF != "argon2id" || env.Cipher != "aes-256-gcm" {
		return nil, fmt.Errorf("unsupported encryption algorithms kdf=%q cipher=%q", env.KDF, env.Cipher)
	}
	if env.KDFParams.Time == 0 || env.KDFParams.Time > maxArgon2Time ||
		env.KDFParams.Memory == 0 || env.KDFParams.Memory > maxArgon2MemoryKiB ||
		env.KDFParams.Threads == 0 || env.KDFParams.Threads > maxArgon2Threads {
		return nil, fmt.Errorf("invalid argon2id parameters in envelope (time=%d, memory_kib=%d, threads=%d)",
			env.KDFParams.Time, env.KDFParams.Memory, env.KDFParams.Threads)
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	if len(salt) < minSaltLen || len(salt) > maxSaltLen {
		return nil, fmt.Errorf("invalid salt length %d (expected %d..%d)", len(salt), minSaltLen, maxSaltLen)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	key := argon2.IDKey([]byte(passphrase), salt, env.KDFParams.Time, env.KDFParams.Memory, env.KDFParams.Threads, argon2KeyLen)
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length %d", len(nonce))
	}

	aad := envelopeAAD(env.FormatVersion, env.KDFParams.Time, env.KDFParams.Memory, env.KDFParams.Threads, salt)
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("decryption failed: wrong passphrase or tampered state file")
	}
	return pt, nil
}

// EncryptFile encrypts a plaintext network.json file in-place atomically (0600)
// without leaving a plaintext .bak backup behind, and wipes any pre-existing plaintext .bak file.
func EncryptFile(path, passphrase string, validateFn func(*Network) error) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %q: %w", path, err)
	}
	defer zeroBytes(raw)
	if IsEncryptedBytes(raw) {
		return fmt.Errorf("state file %q is already encrypted", path)
	}
	net, err := parseNetworkBytes(raw)
	if err != nil {
		return err
	}
	if validateFn != nil {
		if err := validateFn(net); err != nil {
			return fmt.Errorf("state validation failed before encrypt: %w", err)
		}
	}
	enc, err := EncryptBytes(raw, passphrase)
	if err != nil {
		return err
	}
	// Never create a plaintext .bak copy when encrypting the state file!
	if err := atomicWriteFile0600(path, enc, false); err != nil {
		return err
	}
	// Securely wipe and remove any pre-existing plaintext <path>.bak file.
	if err := secureRemoveFile(path + ".bak"); err != nil {
		return fmt.Errorf("remove plaintext backup %q: %w", path+".bak", err)
	}
	return nil
}

func secureRemoveFile(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() && info.Size() > 0 {
		if f, openErr := os.OpenFile(path, os.O_WRONLY, 0o600); openErr == nil {
			zeros := make([]byte, 4096)
			remaining := info.Size()
			for remaining > 0 {
				chunk := int64(len(zeros))
				if remaining < chunk {
					chunk = remaining
				}
				if _, wErr := f.Write(zeros[:chunk]); wErr != nil {
					break
				}
				remaining -= chunk
			}
			_ = f.Sync()
			_ = f.Close()
		}
	}
	return os.Remove(path)
}

// DecryptFile decrypts an encrypted network.json file in-place atomically (0600 + .bak).
func DecryptFile(path, passphrase string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %q: %w", path, err)
	}
	if !IsEncryptedBytes(raw) {
		return fmt.Errorf("state file %q is not encrypted", path)
	}
	pt, err := DecryptBytes(raw, passphrase)
	if err != nil {
		return err
	}
	defer zeroBytes(pt)
	if _, err := parseNetworkBytes(pt); err != nil {
		return fmt.Errorf("decrypted payload is not valid network.json: %w", err)
	}
	return atomicWriteFile0600(path, pt, true)
}

func envelopeAAD(ver int, t, mem uint32, threads uint8, salt []byte) []byte {
	return []byte(fmt.Sprintf("u-vpnet:v%d:argon2id:%d:%d:%d:aes-256-gcm:%x", ver, t, mem, threads, salt))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
