package awg

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/albrys-klanky/u-vpnet/internal/state"
	qrcode "github.com/skip2/go-qrcode"
)

// RenderClientConf renders an AmneziaWG 3.1 / WireGuard client .conf file in exact
// PascalCase format matching amneziawg-tools/src/config.c (RandomTrailers/DisableCookies = on/off).
func RenderClientConf(netState *state.Network, clientID string) (string, error) {
	cl, _ := netState.FindClient(clientID)
	if cl == nil {
		return "", fmt.Errorf("client %q not found", clientID)
	}
	if cl.Revoked {
		return "", fmt.Errorf("client %q is revoked", clientID)
	}
	srv, _ := netState.FindServer(cl.ServerID)
	if srv == nil {
		return "", fmt.Errorf("server %q for client %q not found", cl.ServerID, cl.ID)
	}
	inb, _ := srv.FindInbound(cl.InboundID)
	if inb == nil {
		return "", fmt.Errorf("inbound %q on server %q not found", cl.InboundID, srv.ID)
	}

	var sb strings.Builder
	sb.WriteString("[Interface]\n")
	fmt.Fprintf(&sb, "PrivateKey = %s\n", cl.PrivateKey)
	fmt.Fprintf(&sb, "Address = %s\n", cl.Address)
	if len(netState.Defaults.DNS) > 0 {
		fmt.Fprintf(&sb, "DNS = %s\n", strings.Join(netState.Defaults.DNS, ", "))
	}
	if cl.MTU > 0 {
		fmt.Fprintf(&sb, "MTU = %d\n", cl.MTU)
	}

	if inb.ObfuscationMode == state.ObfuscationAWG31 && inb.AWG != nil {
		if cd := inb.AWG.ClientDefaults; cd != nil {
			if cd.Jc > 0 {
				fmt.Fprintf(&sb, "Jc = %d\n", cd.Jc)
			}
			if cd.Jmin > 0 {
				fmt.Fprintf(&sb, "Jmin = %d\n", cd.Jmin)
			}
			if cd.Jmax > 0 {
				fmt.Fprintf(&sb, "Jmax = %d\n", cd.Jmax)
			}
		}

		fmt.Fprintf(&sb, "S1 = %d\n", inb.AWG.S1)
		fmt.Fprintf(&sb, "S2 = %d\n", inb.AWG.S2)
		fmt.Fprintf(&sb, "S3 = %d\n", inb.AWG.S3)
		fmt.Fprintf(&sb, "S4 = %d\n", inb.AWG.S4)
		fmt.Fprintf(&sb, "H1 = %s\n", inb.AWG.H1)
		fmt.Fprintf(&sb, "H2 = %s\n", inb.AWG.H2)
		fmt.Fprintf(&sb, "H3 = %s\n", inb.AWG.H3)
		fmt.Fprintf(&sb, "H4 = %s\n", inb.AWG.H4)

		if cd := inb.AWG.ClientDefaults; cd != nil {
			if cd.I1 != "" {
				fmt.Fprintf(&sb, "I1 = %s\n", cd.I1)
			}
			if cd.I2 != "" {
				fmt.Fprintf(&sb, "I2 = %s\n", cd.I2)
			}
			if cd.I3 != "" {
				fmt.Fprintf(&sb, "I3 = %s\n", cd.I3)
			}
			if cd.I4 != "" {
				fmt.Fprintf(&sb, "I4 = %s\n", cd.I4)
			}
			if cd.I5 != "" {
				fmt.Fprintf(&sb, "I5 = %s\n", cd.I5)
			}
		}

		if inb.AWG.HeaderProtectionKey != "" {
			fmt.Fprintf(&sb, "HeaderProtectionKey = %s\n", inb.AWG.HeaderProtectionKey)
		}

		if cd := inb.AWG.ClientDefaults; cd != nil {
			if cd.ContentPaddingAddition != "" {
				fmt.Fprintf(&sb, "ContentPaddingAddition = %s\n", cd.ContentPaddingAddition)
			}
			if cd.RekeyAfterTime != "" {
				fmt.Fprintf(&sb, "RekeyAfterTime = %s\n", cd.RekeyAfterTime)
			}
			if cd.RekeyTimeout != "" {
				fmt.Fprintf(&sb, "RekeyTimeout = %s\n", cd.RekeyTimeout)
			}
			if cd.RejectAfterTime != "" {
				fmt.Fprintf(&sb, "RejectAfterTime = %s\n", cd.RejectAfterTime)
			}
			if cd.KeepaliveTimeout != "" {
				fmt.Fprintf(&sb, "KeepaliveTimeout = %s\n", cd.KeepaliveTimeout)
			}
			if cd.MaxHandshakeAttempts != "" {
				fmt.Fprintf(&sb, "MaxHandshakeAttempts = %s\n", cd.MaxHandshakeAttempts)
			}
		}

		// amneziawg-tools/src/config.c strictly parses on/off (NOT true/false).
		fmt.Fprintf(&sb, "RandomTrailers = %s\n", formatOnOff(inb.AWG.RandomTrailers))
		fmt.Fprintf(&sb, "DisableCookies = %s\n", formatOnOff(inb.AWG.DisableCookies))
	}

	sb.WriteString("\n[Peer]\n")
	fmt.Fprintf(&sb, "PublicKey = %s\n", inb.PublicKey)
	if cl.PreSharedKey != "" {
		fmt.Fprintf(&sb, "PresharedKey = %s\n", cl.PreSharedKey)
	}
	endpoint := net.JoinHostPort(srv.Host, strconv.Itoa(inb.ListenPort))
	fmt.Fprintf(&sb, "Endpoint = %s\n", endpoint)
	sb.WriteString("AllowedIPs = 0.0.0.0/0, ::/0\n")
	sb.WriteString("PersistentKeepalive = 25\n")

	return sb.String(), nil
}

// RenderQRTerminal renders a QR code suitable for ANSI terminal output.
func RenderQRTerminal(conf string) (string, error) {
	q, err := qrcode.New(conf, qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("generate QR code: %w", err)
	}
	return q.ToSmallString(false), nil
}

// WriteSecretFile0600 atomically writes secret data to outPath with strict 0600 permissions,
// ensuring pre-existing files with looser permissions (e.g. 0644) are tightened to 0600.
func WriteSecretFile0600(outPath string, data []byte) error {
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".awgmesh-secret-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", outPath, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		return fmt.Errorf("rename %q -> %q: %w", tmpName, outPath, err)
	}
	cleanup = false
	if err := os.Chmod(outPath, 0o600); err != nil {
		return fmt.Errorf("enforce 0600 on %q: %w", outPath, err)
	}
	return nil
}

// WriteQRPNG writes a QR code PNG file atomically with strict 0600 permissions (contains private key).
func WriteQRPNG(conf, outPath string, size int) error {
	if size <= 0 {
		size = 512
	}
	pngBytes, err := qrcode.Encode(conf, qrcode.Medium, size)
	if err != nil {
		return fmt.Errorf("encode QR PNG: %w", err)
	}
	if err := WriteSecretFile0600(outPath, pngBytes); err != nil {
		return fmt.Errorf("write QR PNG %q: %w", outPath, err)
	}
	return nil
}

func formatOnOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}
