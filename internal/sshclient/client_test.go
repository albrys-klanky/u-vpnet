package sshclient

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/state"
)

func TestSSHClientConnectExecSudoAndSFTP(t *testing.T) {
	tmp := t.TempDir()
	srv, err := NewMockServer(tmp, func(cmd string) (string, string, int) {
		unwrapped := StripSudoWrapper(cmd)
		switch {
		case unwrapped == "echo hello":
			return "hello\n", "", 0
		case unwrapped == "id -u":
			if strings.HasPrefix(cmd, "sudo -n -- sh -c ") {
				return "0\n", "", 0
			}
			return "1000\n", "", 0
		case unwrapped == "fail-cmd":
			return "", "boom\n", 42
		default:
			return "ok\n", "", 0
		}
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg := state.SSHConfig{
		Port:               srv.Port,
		User:               "ubuntu",
		KeyPath:            srv.ClientKey,
		HostKeyFingerprint: srv.Fingerprint,
	}
	cli, err := Dial(ctx, srv.Host, cfg, DialOptions{})
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer cli.Close()

	// 1. Regular Run
	res, err := cli.Run(ctx, "echo hello")
	if err != nil || res.Stdout != "hello\n" || res.ExitCode != 0 {
		t.Fatalf("Run echo hello: res=%+v err=%v", res, err)
	}

	// 2. RunSudo wraps non-root user with sudo -n -- sh -c
	res, err = cli.RunSudo(ctx, "id -u")
	if err != nil || res.Stdout != "0\n" {
		t.Fatalf("RunSudo id -u: res=%+v err=%v", res, err)
	}

	// 3. Non-zero exit code returns error + exit code
	res, err = cli.Run(ctx, "fail-cmd")
	if err == nil || res.ExitCode != 42 || !strings.Contains(res.Stderr, "boom") {
		t.Fatalf("expected exit 42 with boom, got res=%+v err=%v", res, err)
	}

	// 4. SFTP UploadBytes (0600) + DownloadBytes
	remoteFile := filepath.Join(srv.SFTPRoot, "etc", "u-sing-box", "config.json")
	payload := []byte(`{"secret":"top-secret-value"}`)
	if err := cli.UploadBytes(ctx, remoteFile, payload, 0o600); err != nil {
		t.Fatalf("UploadBytes: %v", err)
	}
	info, err := os.Stat(remoteFile)
	if err != nil {
		t.Fatalf("stat uploaded file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permission on uploaded file, got %04o", perm)
	}
	downloaded, err := cli.DownloadBytes(ctx, remoteFile)
	if err != nil {
		t.Fatalf("DownloadBytes: %v", err)
	}
	if string(downloaded) != string(payload) {
		t.Fatalf("downloaded payload mismatch: got %q", string(downloaded))
	}
}

func TestSSHClientMitMHostKeyMismatchBlocked(t *testing.T) {
	tmp := t.TempDir()
	srv, err := NewMockServer(tmp, func(cmd string) (string, string, int) {
		return "should-never-run\n", "", 0
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	// Attacker presents a different host key than what is pinned in network.json.
	wrongFP, err := GenerateRandomFingerprint()
	if err != nil {
		t.Fatalf("GenerateRandomFingerprint: %v", err)
	}
	if wrongFP == srv.Fingerprint {
		t.Fatal("random fingerprint unexpectedly collided")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := state.SSHConfig{
		Port:               srv.Port,
		User:               "ubuntu",
		KeyPath:            srv.ClientKey,
		HostKeyFingerprint: wrongFP,
	}
	cli, err := Dial(ctx, srv.Host, cfg, DialOptions{})
	if err == nil {
		_ = cli.Close()
		t.Fatal("SECURITY FAILURE: Dial succeeded despite mismatched host key fingerprint (MitM not blocked)")
	}
	if !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("expected host key mismatch error, got: %v", err)
	}
	if len(srv.Commands()) != 0 {
		t.Fatalf("expected 0 commands executed on MitM host, got %v", srv.Commands())
	}
}

func TestSSHClientRejectsMissingFingerprint(t *testing.T) {
	ctx := context.Background()
	_, err := Dial(ctx, "127.0.0.1", state.SSHConfig{
		Port:               22,
		User:               "ubuntu",
		KeyPath:            "/nonexistent",
		HostKeyFingerprint: "",
	}, DialOptions{})
	if err == nil {
		t.Fatal("expected error for missing host_key_fingerprint")
	}
}

func TestSSHClientProxyJumpBothPinned(t *testing.T) {
	tmpJump := t.TempDir()
	tmpTarget := t.TempDir()

	jumpSrv, err := NewMockServer(tmpJump, func(cmd string) (string, string, int) {
		return "jump\n", "", 0
	})
	if err != nil {
		t.Fatalf("jump NewMockServer: %v", err)
	}
	defer jumpSrv.Close()

	targetSrv, err := NewMockServer(tmpTarget, func(cmd string) (string, string, int) {
		return "reached-target-via-jump\n", "", 0
	})
	if err != nil {
		t.Fatalf("target NewMockServer: %v", err)
	}
	defer targetSrv.Close()

	netState := state.NewNetwork("jump-test", state.EngineTypeUSingBox)
	netState.Servers = []state.Server{
		{
			ID:   "bastion",
			Host: jumpSrv.Host,
			SSH: state.SSHConfig{
				Port:               jumpSrv.Port,
				User:               "ubuntu",
				KeyPath:            jumpSrv.ClientKey,
				HostKeyFingerprint: jumpSrv.Fingerprint,
			},
		},
		{
			ID:   "target",
			Host: targetSrv.Host,
			SSH: state.SSHConfig{
				Port:               targetSrv.Port,
				User:               "ubuntu",
				KeyPath:            targetSrv.ClientKey,
				HostKeyFingerprint: targetSrv.Fingerprint,
				ProxyJump:          "bastion",
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cli, err := Dial(ctx, targetSrv.Host, netState.Servers[1].SSH, DialOptions{
		JumpResolver: NewJumpResolver(netState),
	})
	if err != nil {
		t.Fatalf("Dial via ProxyJump failed: %v", err)
	}
	defer cli.Close()

	res, err := cli.Run(ctx, "uname -a")
	if err != nil {
		t.Fatalf("Run over ProxyJump: %v", err)
	}
	if strings.TrimSpace(res.Stdout) != "reached-target-via-jump" {
		t.Fatalf("unexpected stdout: %q", res.Stdout)
	}
}

func TestSSHClientRejectsProxyJumpWithSOCKS5(t *testing.T) {
	fp, err := GenerateRandomFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	_, err = Dial(context.Background(), "127.0.0.1", state.SSHConfig{
		Port:               22,
		User:               "ubuntu",
		KeyPath:            "/nonexistent",
		HostKeyFingerprint: fp,
		ProxyJump:          "bastion",
		SOCKS5Proxy:        "127.0.0.1:1080",
	}, DialOptions{})
	if err == nil || !strings.Contains(err.Error(), "cannot be configured simultaneously") {
		t.Fatalf("expected proxy_jump+socks5 rejection, got: %v", err)
	}
}

func TestSSHClientRunCancellationRaceFree(t *testing.T) {
	tmp := t.TempDir()
	srv, err := NewMockServer(tmp, func(cmd string) (string, string, int) {
		time.Sleep(150 * time.Millisecond)
		return "late output\n", "late err\n", 0
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	cli, err := Dial(context.Background(), srv.Host, state.SSHConfig{
		Port:               srv.Port,
		User:               "ubuntu",
		KeyPath:            srv.ClientKey,
		HostKeyFingerprint: srv.Fingerprint,
	}, DialOptions{})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cli.Close()

	runCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = cli.Run(runCtx, "slow-cmd")
	if err == nil {
		t.Fatal("expected context deadline exceeded error")
	}
}
