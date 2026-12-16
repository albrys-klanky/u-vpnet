package awg

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

const (
	PresetRFStrict   = "rf-strict"
	PresetRFBalanced = "rf-balanced"

	// DefaultQUICCPS is a verified QUIC-like CPS signature using ONLY tags
	// supported by u-sing-box and amneziawg-go/v3 (<b>, <t>, <r>, <rc>, <rd>).
	// Never uses unsupported <c> tag.
	DefaultQUICCPS = "<b 0xc70000000108><r 8><b 0x0000><r 16>"
)

// GenerateServerPreset creates an AWG 3.1 server configuration tailored for DPI circumvention in Russia.
// All generated values strictly satisfy u-sing-box and amneziawg-go/v3 invariants:
//   - Non-zero 32-byte HeaderProtectionKey
//   - Equal S1==S2==S3==S4 >= 12 (prevents packet misclassification with RandomTrailers)
//   - Single-value H1..H4 = "1".."4"
//   - Strict CPS tags (no <c>)
func GenerateServerPreset(preset string) (*state.AWGServerConfig, error) {
	hpk, err := crypto.GenerateRandomKey32()
	if err != nil {
		return nil, fmt.Errorf("generate header protection key: %w", err)
	}

	switch preset {
	case "", PresetRFStrict:
		s := randRange(20, 40)
		jc := randRange(4, 6)
		return &state.AWGServerConfig{
			S1:                  s,
			S2:                  s,
			S3:                  s,
			S4:                  s,
			H1:                  "1",
			H2:                  "2",
			H3:                  "3",
			H4:                  "4",
			HeaderProtectionKey: hpk,
			RandomTrailers:      true,
			DisableCookies:      true,
			ClientDefaults: &state.AWGClientDefaults{
				Jc:                     jc,
				Jmin:                   40,
				Jmax:                   70,
				I1:                     DefaultQUICCPS,
				ContentPaddingAddition: "0-32",
				RekeyAfterTime:         "110-125",
				RekeyTimeout:           "4-6",
				RejectAfterTime:        "175-185",
				KeepaliveTimeout:       "9-12",
				MaxHandshakeAttempts:   "18-22",
			},
		}, nil

	case PresetRFBalanced:
		s := randRange(12, 24)
		return &state.AWGServerConfig{
			S1:                  s,
			S2:                  s,
			S3:                  s,
			S4:                  s,
			H1:                  "1",
			H2:                  "2",
			H3:                  "3",
			H4:                  "4",
			HeaderProtectionKey: hpk,
			RandomTrailers:      true,
			DisableCookies:      true,
			ClientDefaults: &state.AWGClientDefaults{
				Jc:                     3,
				Jmin:                   30,
				Jmax:                   60,
				I1:                     DefaultQUICCPS,
				ContentPaddingAddition: "0-16",
				RekeyAfterTime:         "115-125",
				RekeyTimeout:           "4-6",
				RejectAfterTime:        "175-185",
				KeepaliveTimeout:       "9-12",
				MaxHandshakeAttempts:   "18-22",
			},
		}, nil

	default:
		return nil, fmt.Errorf("unknown AWG preset %q (supported: %s, %s)", preset, PresetRFStrict, PresetRFBalanced)
	}
}

// ClientOnlyObfuscationPreset returns client-only AWG obfuscation parameters
// safe for plain WireGuard servers like Cloudflare WARP or Proton VPN
// (zero wire-mutating options: no S1..S4, H1..H4, HeaderProtectionKey, RandomTrailers).
func ClientOnlyObfuscationPreset() *state.AWGClientConfig {
	return &state.AWGClientConfig{
		Jc:   4,
		Jmin: 40,
		Jmax: 70,
		I1:   DefaultQUICCPS,
	}
}

func randRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal-minVal+1)))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}
