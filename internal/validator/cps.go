package validator

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ValidateCPSSignature validates an AWG 3.1 CPS signature string (I1..I5)
// strictly matching u-sing-box (transport/awg/endpoint.go:422-442) and amneziawg-go/v3.
// Allowed tags ONLY:
//   - <b 0x...>  (non-empty even-length hex)
//   - <t>        (4-byte unix timestamp)
//   - <r N>      (N random bytes, 1..1000)
//   - <rc N>     (N random ASCII letters, 1..1000)
//   - <rd N>     (N random ASCII digits, 1..1000)
//
// Unsupported legacy/speculative tags like <c>, <d>, <ds>, <dz> are explicitly rejected.
func ValidateCPSSignature(sig string) error {
	if strings.TrimSpace(sig) == "" {
		return nil
	}

	i := 0
	tagCount := 0
	for i < len(sig) {
		if sig[i] != '<' {
			return fmt.Errorf("unexpected character %q at offset %d (expected '<')", sig[i], i)
		}
		end := strings.IndexByte(sig[i:], '>')
		if end < 0 {
			return fmt.Errorf("unclosed tag starting at offset %d", i)
		}
		content := sig[i+1 : i+end]
		if content == "" {
			return fmt.Errorf("empty tag <> at offset %d", i)
		}
		if err := validateSingleCPSTag(content); err != nil {
			return fmt.Errorf("invalid CPS tag <%s> at offset %d: %w", content, i, err)
		}
		tagCount++
		i += end + 1
	}

	if tagCount == 0 {
		return errors.New("CPS signature contains no tags")
	}
	return nil
}

func validateSingleCPSTag(content string) error {
	parts := strings.Fields(content)
	if len(parts) == 0 {
		return errors.New("empty tag")
	}

	switch parts[0] {
	case "t":
		if len(parts) != 1 {
			return errors.New("<t> takes no arguments")
		}
		return nil

	case "b":
		if len(parts) != 2 {
			return errors.New("<b> requires exactly one hex argument (e.g. <b 0x0102>)")
		}
		raw := parts[1]
		if !strings.HasPrefix(raw, "0x") && !strings.HasPrefix(raw, "0X") {
			return errors.New("<b> hex argument must start with 0x")
		}
		hexStr := raw[2:]
		if len(hexStr) == 0 {
			return errors.New("<b> hex payload must not be empty")
		}
		if len(hexStr)%2 != 0 {
			return errors.New("<b> hex payload must have even length")
		}
		if _, err := hex.DecodeString(hexStr); err != nil {
			return fmt.Errorf("<b> invalid hex: %w", err)
		}
		return nil

	case "r", "rc", "rd":
		if len(parts) != 2 {
			return fmt.Errorf("<%s> requires exactly one integer length argument", parts[0])
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil {
			return fmt.Errorf("<%s> length must be an integer: %w", parts[0], err)
		}
		if n < 1 || n > 1000 {
			return fmt.Errorf("<%s> length must be in range 1..1000, got %d", parts[0], n)
		}
		return nil

	case "c", "d", "ds", "dz":
		return fmt.Errorf("unsupported CPS tag <%s>: rejected by u-sing-box and amneziawg-go/v3", parts[0])

	default:
		return fmt.Errorf("unknown CPS tag %q (allowed: b, t, r, rc, rd)", parts[0])
	}
}

type Uint32Range struct {
	Min uint32
	Max uint32
}

// ParseUint32Range parses an AWG H1..H4 value ("1" or "100-200").
// Zero is forbidden per u-sing-box transport/awg/endpoint.go:199-235.
func ParseUint32Range(s string) (Uint32Range, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Uint32Range{}, errors.New("range value is empty")
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return Uint32Range{}, fmt.Errorf("invalid range %q", s)
		}
		lo, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 32)
		if err != nil {
			return Uint32Range{}, fmt.Errorf("invalid range min in %q: %w", s, err)
		}
		hi, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
		if err != nil {
			return Uint32Range{}, fmt.Errorf("invalid range max in %q: %w", s, err)
		}
		if lo == 0 || hi == 0 {
			return Uint32Range{}, fmt.Errorf("range %q must not contain 0", s)
		}
		if lo > hi {
			return Uint32Range{}, fmt.Errorf("range min > max in %q", s)
		}
		return Uint32Range{Min: uint32(lo), Max: uint32(hi)}, nil
	}

	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return Uint32Range{}, fmt.Errorf("invalid uint32 %q: %w", s, err)
	}
	if v == 0 {
		return Uint32Range{}, errors.New("header value must not be 0")
	}
	return Uint32Range{Min: uint32(v), Max: uint32(v)}, nil
}

// RangesOverlap returns true if two closed [Min, Max] ranges overlap.
func RangesOverlap(a, b Uint32Range) bool {
	return a.Min <= b.Max && b.Min <= a.Max
}

// ParseUint16RangeBounds parses an AWG 3.1 uint16 range string ("25", "0-32", or "(off)" if allowOff)
// and returns its closed [min, max] bounds. Empty string or "(off)" returns (0, 0, nil).
func ParseUint16RangeBounds(s string, allowOff bool) (uint16, uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, nil
	}
	if allowOff && s == "(off)" {
		return 0, 0, nil
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return 0, 0, fmt.Errorf("invalid uint16 range %q", s)
		}
		lo, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid min in %q: %w", s, err)
		}
		hi, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid max in %q: %w", s, err)
		}
		if lo > hi {
			return 0, 0, fmt.Errorf("min > max in %q", s)
		}
		return uint16(lo), uint16(hi), nil
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid uint16 value %q: %w", s, err)
	}
	return uint16(v), uint16(v), nil
}

// ValidateUint16Range validates an AWG 3.1 uint16 range string ("25", "0-32", or "(off)" if allowOff).
func ValidateUint16Range(s string, allowOff bool) error {
	_, _, err := ParseUint16RangeBounds(s, allowOff)
	return err
}
