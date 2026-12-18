package ops

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
)

const (
	// IPv4ICMPHeaderOverhead is IPv4 header (20) + ICMP header (8).
	IPv4ICMPHeaderOverhead = 28
	// IPv6ICMPHeaderOverhead is IPv6 header (40) + ICMPv6 header (8).
	IPv6ICMPHeaderOverhead = 48
)

var (
	validMTUHostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$`)
	pingMTUHintRe      = regexp.MustCompile(`(?i)\bmtu\s*=?\s*(\d{3,5})\b`)
)

// MTUProbeOptions configures an active Linux DF-ping Path MTU Discovery probe.
type MTUProbeOptions struct {
	IPv6            bool
	MinMTU          int // defaults to 576 (IPv4) or 1280 (IPv6)
	MaxMTU          int // defaults to 1500
	OverheadWorst   int // optional worst-case tunnel overhead (WG + S4 + max CPA)
	OverheadTypical int // optional typical tunnel overhead (WG + S4, without max CPA)
}

// MTUProbeResult holds the measured Path MTU and optional tunnel MTU recommendations.
type MTUProbeResult struct {
	TargetHost     string `json:"target_host"`
	Family         string `json:"family"`
	PathMTU        int    `json:"path_mtu"`
	Probes         int    `json:"probes"`
	RecommendedMTU int    `json:"recommended_mtu,omitempty"`
	TypicalMTU     int    `json:"typical_mtu,omitempty"`
	Warning        string `json:"warning,omitempty"`
}

// ProbePathMTU performs binary-search Path MTU Discovery from a Linux host over SSH
// using `ping` with Don't Fragment (`-M do`). It installs nothing and creates no files.
func ProbePathMTU(ctx context.Context, r sshclient.Runner, targetHost string, opts MTUProbeOptions) (*MTUProbeResult, error) {
	target, isV6, err := validateMTUTarget(targetHost, opts.IPv6)
	if err != nil {
		return nil, err
	}

	family := "ipv4"
	flag := "-4"
	hdr := IPv4ICMPHeaderOverhead
	minDefault := 576
	if isV6 {
		family = "ipv6"
		flag = "-6"
		hdr = IPv6ICMPHeaderOverhead
		minDefault = 1280
	}

	minMTU := opts.MinMTU
	if minMTU <= 0 {
		minMTU = minDefault
	}
	maxMTU := opts.MaxMTU
	if maxMTU <= 0 {
		maxMTU = 1500
	}
	if minMTU < hdr {
		return nil, fmt.Errorf("min MTU (%d) must be >= %d for %s ICMP header", minMTU, hdr, family)
	}
	if minMTU > maxMTU {
		return nil, fmt.Errorf("min MTU (%d) must be <= max MTU (%d)", minMTU, maxMTU)
	}
	if maxMTU > 9216 {
		return nil, fmt.Errorf("max MTU (%d) exceeds supported upper limit 9216", maxMTU)
	}

	probes := 0
	sendProbe := func(mtu int) (bool, int, error) {
		payload := mtu - hdr
		cmd := fmt.Sprintf("ping %s -c 1 -W 1 -M do -s %d -- %s", flag, payload, sshclient.ShellQuote(target))
		res, runErr := r.Run(ctx, cmd)
		probes++
		if ctx.Err() != nil {
			return false, 0, ctx.Err()
		}
		if runErr == nil && res != nil && res.ExitCode == 0 {
			return true, 0, nil
		}

		combined := ""
		if res != nil {
			combined = res.Stdout + "\n" + res.Stderr
		} else if runErr != nil {
			combined = runErr.Error()
		}
		lower := strings.ToLower(combined)
		for _, fatal := range []string{
			"command not found",
			"not found",
			"invalid option",
			"unrecognized option",
			"unknown host",
			"name or service not known",
			"temporary failure in name resolution",
			"operation not permitted",
			"permission denied",
			"network is unreachable",
		} {
			if strings.Contains(lower, fatal) {
				return false, 0, fmt.Errorf("ping probe failed on %s: %s", r.Host(), strings.TrimSpace(combined))
			}
		}

		// Parse optional ICMP "Frag needed (mtu = NNNN)" / "local error: message too long, mtu=NNNN" hint.
		hint := 0
		if m := pingMTUHintRe.FindStringSubmatch(combined); len(m) == 2 {
			if v, err := strconv.Atoi(m[1]); err == nil && v >= hdr && v < mtu {
				hint = v
			}
		}
		return false, hint, nil
	}

	// Verify minimum MTU is reachable first so we fail cleanly on unreachable targets.
	ok, _, err := sendProbe(minMTU)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("target %s did not respond to DF ping at minimum MTU %d", target, minMTU)
	}

	best := minMTU
	lo := minMTU + 1
	hi := maxMTU

	// Fast-path probe at maxMTU: succeeds in 2 probes on clean 1500-byte paths and
	// immediately triggers ICMP "mtu=NNNN" hints when a lower hop exists.
	if maxMTU > minMTU {
		ok, hint, err := sendProbe(maxMTU)
		if err != nil {
			return nil, err
		}
		if ok {
			best = maxMTU
			lo = hi + 1
		} else if hint >= minMTU && hint < maxMTU {
			okHint, _, err := sendProbe(hint)
			if err != nil {
				return nil, err
			}
			if okHint {
				best = hint
				lo = hi + 1
			} else {
				hi = hint - 1
			}
		} else {
			hi = maxMTU - 1
		}
	}

	for lo <= hi {
		mid := lo + (hi-lo)/2
		ok, hint, err := sendProbe(mid)
		if err != nil {
			return nil, err
		}
		if ok {
			best = mid
			lo = mid + 1
		} else {
			if hint >= minMTU && hint < mid {
				hi = hint
			} else {
				hi = mid - 1
			}
		}
	}

	out := &MTUProbeResult{
		TargetHost: target,
		Family:     family,
		PathMTU:    best,
		Probes:     probes,
	}
	if opts.OverheadWorst > 0 {
		rec := best - opts.OverheadWorst
		if rec < 576 {
			out.Warning = fmt.Sprintf("measured Path MTU %d minus worst-case overhead %d gives %d (< 576)", best, opts.OverheadWorst, rec)
		} else {
			out.RecommendedMTU = rec
		}
	}
	if opts.OverheadTypical > 0 {
		typ := best - opts.OverheadTypical
		if typ >= 576 {
			out.TypicalMTU = typ
		}
	}
	return out, nil
}

// validateMTUTarget strictly validates an IP or DNS hostname before passing it to a remote shell command.
func validateMTUTarget(raw string, forceV6 bool) (string, bool, error) {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > 253 || strings.HasPrefix(t, "-") {
		return "", false, fmt.Errorf("invalid MTU probe target %q", raw)
	}
	if addr, err := netip.ParseAddr(t); err == nil {
		if addr.Zone() != "" {
			return "", false, fmt.Errorf("IPv6 zone identifiers are not supported in MTU probe target %q", raw)
		}
		if forceV6 && !addr.Is6() {
			return "", false, fmt.Errorf("target %q is IPv4, cannot probe with --ipv6", raw)
		}
		return addr.String(), addr.Is6(), nil
	}
	if !validMTUHostnameRe.MatchString(t) {
		return "", false, errors.New("MTU probe target must be a valid IP address or DNS hostname")
	}
	// Reject all-numeric dotted strings like 999.999.999.999.
	lastLabel := strings.TrimSuffix(t, ".")
	if idx := strings.LastIndexByte(lastLabel, '.'); idx >= 0 {
		lastLabel = lastLabel[idx+1:]
	}
	allDigits := len(lastLabel) > 0
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", false, fmt.Errorf("invalid MTU probe target %q", raw)
	}
	return t, forceV6, nil
}
