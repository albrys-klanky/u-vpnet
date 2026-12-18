package ops

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

func parsePingSize(cmd string) int {
	fields := strings.Fields(cmd)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "-s" {
			n, _ := strconv.Atoi(fields[i+1])
			return n
		}
	}
	return -1
}

func TestProbePathMTUBinarySearchAndHints(t *testing.T) {
	t.Run("IPv4 exact path MTU discovery", func(t *testing.T) {
		const actualMTU = 1420
		tmp := t.TempDir()
		srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
			if !strings.Contains(cmd, " -4 ") || !strings.Contains(cmd, " -M do ") {
				return "", "missing -4 or -M do", 2
			}
			size := parsePingSize(cmd)
			if size+IPv4ICMPHeaderOverhead <= actualMTU {
				return fmt.Sprintf("64 bytes: icmp_seq=1\n"), "", 0
			}
			return "", fmt.Sprintf("ping: local error: message too long, mtu=%d\n", actualMTU), 1
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := sshclient.Dial(ctx, srv.Host, state.SSHConfig{
			Port: srv.Port, User: "ubuntu", KeyPath: srv.ClientKey, HostKeyFingerprint: srv.Fingerprint,
		}, sshclient.DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()

		res, err := ProbePathMTU(ctx, r, "203.0.113.20", MTUProbeOptions{
			OverheadWorst:   116, // 60 WG + 24 S4 + 32 CPA
			OverheadTypical: 84,  // 60 WG + 24 S4
		})
		if err != nil {
			t.Fatalf("ProbePathMTU: %v", err)
		}
		if res.PathMTU != actualMTU || res.Family != "ipv4" {
			t.Fatalf("expected PathMTU=%d ipv4, got %+v", actualMTU, res)
		}
		if res.RecommendedMTU != 1304 || res.TypicalMTU != 1336 {
			t.Fatalf("unexpected tunnel MTU recommendations: %+v", res)
		}
		// With ICMP MTU hint, binary search converges in very few probes.
		if res.Probes > 6 {
			t.Fatalf("expected ICMP mtu hint to accelerate search, got %d probes", res.Probes)
		}
	})

	t.Run("IPv6 without ICMP mtu hint", func(t *testing.T) {
		const actualMTU = 1388
		tmp := t.TempDir()
		srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
			if !strings.Contains(cmd, " -6 ") {
				return "", "expected -6", 2
			}
			size := parsePingSize(cmd)
			if size+IPv6ICMPHeaderOverhead <= actualMTU {
				return "ok\n", "", 0
			}
			return "", "100% packet loss\n", 1
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := sshclient.Dial(ctx, srv.Host, state.SSHConfig{
			Port: srv.Port, User: "ubuntu", KeyPath: srv.ClientKey, HostKeyFingerprint: srv.Fingerprint,
		}, sshclient.DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()

		res, err := ProbePathMTU(ctx, r, "2001:db8::1", MTUProbeOptions{})
		if err != nil {
			t.Fatalf("ProbePathMTU IPv6: %v", err)
		}
		if res.PathMTU != actualMTU || res.Family != "ipv6" {
			t.Fatalf("expected PathMTU=%d ipv6, got %+v", actualMTU, res)
		}
	})

	t.Run("rejects unsafe target and unreachable minimum MTU", func(t *testing.T) {
		tmp := t.TempDir()
		srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
			return "", "100% packet loss\n", 1
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := sshclient.Dial(ctx, srv.Host, state.SSHConfig{
			Port: srv.Port, User: "ubuntu", KeyPath: srv.ClientKey, HostKeyFingerprint: srv.Fingerprint,
		}, sshclient.DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()

		for _, bad := range []string{"", "1.1.1.1; id", "-s", "999.999.999.999", "fe80::1%eth0", "1.1.1.1\nid"} {
			if _, err := ProbePathMTU(ctx, r, bad, MTUProbeOptions{}); err == nil {
				t.Fatalf("expected invalid target %q to be rejected", bad)
			}
		}
		if _, err := ProbePathMTU(ctx, r, "198.51.100.1", MTUProbeOptions{IPv6: true}); err == nil {
			t.Fatal("expected IPv4 target with IPv6=true to be rejected")
		}
		if _, err := ProbePathMTU(ctx, r, "198.51.100.1", MTUProbeOptions{MinMTU: 1500, MaxMTU: 1400}); err == nil {
			t.Fatal("expected min > max MTU to be rejected")
		}
		if _, err := ProbePathMTU(ctx, r, "198.51.100.1", MTUProbeOptions{}); err == nil || !strings.Contains(err.Error(), "minimum MTU") {
			t.Fatalf("expected unreachable minimum MTU error, got: %v", err)
		}
	})
}
