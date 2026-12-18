package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/state"
	"golang.org/x/crypto/ssh"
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

func TestSSHClientPasswordAndKeyboardInteractiveAuth(t *testing.T) {
	const testPass = "hunter2-secret-pass"

	t.Run("password auth via cfg.Password, env, per-server env, and DialOptions", func(t *testing.T) {
		tmp := t.TempDir()
		srv, err := NewMockServerWithOptions(tmp, func(cmd string) (string, string, int) {
			return "authed-ok\n", "", 0
		}, MockServerOptions{
			Password:         testPass,
			DisablePublicKey: true,
		})
		if err != nil {
			t.Fatalf("NewMockServerWithOptions: %v", err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		// 1. Direct cfg.Password
		cli, err := Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "root",
			Password:           testPass,
			HostKeyFingerprint: srv.Fingerprint,
		}, DialOptions{ServerID: "ru-vps"})
		if err != nil {
			t.Fatalf("Dial with cfg.Password: %v", err)
		}
		res, err := cli.Run(ctx, "whoami")
		_ = cli.Close()
		if err != nil || strings.TrimSpace(res.Stdout) != "authed-ok" {
			t.Fatalf("Run after cfg.Password auth: res=%+v err=%v", res, err)
		}

		// 2. Per-server env UVPNET_SSH_PASSWORD_RU_VPS takes precedence over global env
		t.Setenv("UVPNET_SSH_PASSWORD", "wrong-global")
		t.Setenv("UVPNET_SSH_PASSWORD_RU_VPS", testPass)
		cli, err = Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "root",
			HostKeyFingerprint: srv.Fingerprint,
		}, DialOptions{ServerID: "ru-vps"})
		if err != nil {
			t.Fatalf("Dial with per-server env password: %v", err)
		}
		_ = cli.Close()

		// 3. DialOptions.Password overrides wrong env & cfg.Password
		cli, err = Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "root",
			Password:           "wrong-cfg",
			HostKeyFingerprint: srv.Fingerprint,
		}, DialOptions{ServerID: "other-srv", Password: testPass})
		if err != nil {
			t.Fatalf("Dial with DialOptions.Password: %v", err)
		}
		_ = cli.Close()

		// 4. Wrong password is rejected
		_, err = Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "root",
			HostKeyFingerprint: srv.Fingerprint,
		}, DialOptions{ServerID: "other-srv", Password: "wrong-password"})
		if err == nil {
			t.Fatal("expected wrong password to fail authentication")
		}

		// 5. SECURITY: MitM host key mismatch is STRICTLY blocked even when password is valid!
		wrongFP, _ := GenerateRandomFingerprint()
		_, err = Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "root",
			Password:           testPass,
			HostKeyFingerprint: wrongFP,
		}, DialOptions{ServerID: "ru-vps"})
		if err == nil || !strings.Contains(err.Error(), "host key mismatch") {
			t.Fatalf("SECURITY FAILURE: expected host key mismatch error under password auth, got: %v", err)
		}
	})

	t.Run("PAM keyboard-interactive auth", func(t *testing.T) {
		tmp := t.TempDir()
		srv, err := NewMockServerWithOptions(tmp, func(cmd string) (string, string, int) {
			return "ki-ok\n", "", 0
		}, MockServerOptions{
			Password:            testPass,
			KeyboardInteractive: true,
			DisablePublicKey:    true,
		})
		if err != nil {
			t.Fatalf("NewMockServerWithOptions: %v", err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cli, err := Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "ubuntu",
			Password:           testPass,
			HostKeyFingerprint: srv.Fingerprint,
		}, DialOptions{ServerID: "ki-srv"})
		if err != nil {
			t.Fatalf("Dial keyboard-interactive: %v", err)
		}
		defer cli.Close()
		res, err := cli.Run(ctx, "echo hi")
		if err != nil || strings.TrimSpace(res.Stdout) != "ki-ok" {
			t.Fatalf("Run after keyboard-interactive: res=%+v err=%v", res, err)
		}
	})
}

func TestSSHClientRunSudoWithPasswordAndRoot(t *testing.T) {
	const sudoSecret = "SudoSecretPass!999"

	t.Run("non-root uses sudo -S stdin and redacts password from output", func(t *testing.T) {
		tmp := t.TempDir()
		var gotCmd, gotStdin string
		srv, err := NewMockServerWithOptions(tmp, nil, MockServerOptions{
			Password:         sudoSecret,
			DisablePublicKey: true,
			ExecWithStdin: func(cmd, stdin string) (string, string, int) {
				gotCmd = cmd
				gotStdin = stdin
				// Intentionally echo secret in stderr to prove client redacts it!
				return "ok-" + sudoSecret + "\n", "warn-" + sudoSecret + "\n", 0
			},
		})
		if err != nil {
			t.Fatalf("NewMockServerWithOptions: %v", err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cli, err := Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "ubuntu",
			Password:           sudoSecret,
			HostKeyFingerprint: srv.Fingerprint,
		}, DialOptions{ServerID: "ubuntu-srv"})
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer cli.Close()

		res, err := cli.RunSudo(ctx, "systemctl status u-sing-box")
		if err != nil {
			t.Fatalf("RunSudo: %v", err)
		}
		if !strings.HasPrefix(gotCmd, "sudo -S -p '' -- sh -c ") {
			t.Fatalf("expected sudo -S wrapper, got cmd: %q", gotCmd)
		}
		if strings.Contains(gotCmd, sudoSecret) {
			t.Fatalf("SECURITY FAILURE: password appeared in command argv: %q", gotCmd)
		}
		if gotStdin != sudoSecret+"\n" {
			t.Fatalf("expected password via stdin, got %q", gotStdin)
		}
		if strings.Contains(res.Stdout, sudoSecret) || strings.Contains(res.Stderr, sudoSecret) {
			t.Fatalf("SECURITY FAILURE: password was not redacted from stdout/stderr: stdout=%q stderr=%q", res.Stdout, res.Stderr)
		}
	})

	t.Run("root runs directly without sudo wrapper", func(t *testing.T) {
		tmp := t.TempDir()
		var gotCmd string
		srv, err := NewMockServerWithOptions(tmp, func(cmd string) (string, string, int) {
			gotCmd = cmd
			return "0\n", "", 0
		}, MockServerOptions{
			Password:         sudoSecret,
			DisablePublicKey: true,
		})
		if err != nil {
			t.Fatalf("NewMockServerWithOptions: %v", err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cli, err := Dial(ctx, srv.Host, state.SSHConfig{
			Port:               srv.Port,
			User:               "root",
			Password:           sudoSecret,
			HostKeyFingerprint: srv.Fingerprint,
		}, DialOptions{ServerID: "root-srv"})
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer cli.Close()

		if _, err := cli.RunSudo(ctx, "id -u"); err != nil {
			t.Fatalf("RunSudo as root: %v", err)
		}
		if gotCmd != "id -u" {
			t.Fatalf("expected root to run directly without sudo, got %q", gotCmd)
		}
	})
}

func TestSSHClientKeyboardInteractiveRefusesMultiAndEchoed(t *testing.T) {
	const secret = "never-send-this-password"
	cases := []struct {
		name      string
		questions []string
		echos     []bool
	}{
		{
			name:      "multi-question 2FA prompt",
			questions: []string{"Password: ", "Verification code: "},
			echos:     []bool{false, false},
		},
		{
			name:      "echoed prompt",
			questions: []string{"Username: "},
			echos:     []bool{true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			hostSigner, err := ssh.NewSignerFromKey(hostPriv)
			if err != nil {
				t.Fatal(err)
			}
			fp := ssh.FingerprintSHA256(hostSigner.PublicKey())

			var mu sync.Mutex
			var leaked bool
			srvCfg := &ssh.ServerConfig{
				KeyboardInteractiveCallback: func(conn ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					answers, err := challenge(conn.User(), "", tc.questions, tc.echos)
					if err != nil {
						return nil, err
					}
					mu.Lock()
					for _, a := range answers {
						if strings.Contains(a, secret) {
							leaked = true
						}
					}
					mu.Unlock()
					return nil, os.ErrPermission
				},
			}
			srvCfg.AddHostKey(hostSigner)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, dialErr := Dial(ctx, "127.0.0.1", state.SSHConfig{
				Port:               ln.Addr().(*net.TCPAddr).Port,
				User:               "ubuntu",
				Password:           secret,
				HostKeyFingerprint: fp,
			}, DialOptions{ServerID: "ki-strict"})
			if dialErr == nil {
				t.Fatalf("expected Dial to refuse %s", tc.name)
			}
			if !strings.Contains(dialErr.Error(), "refusing to send SSH password") {
				t.Fatalf("expected explicit refusal error for %s, got: %v", tc.name, dialErr)
			}
			mu.Lock()
			wasLeaked := leaked
			mu.Unlock()
			if wasLeaked {
				t.Fatalf("SECURITY FAILURE: password was sent to %s", tc.name)
			}
		})
	}
}

func TestSSHClientProxyJumpDoesNotLeakGlobalPassword(t *testing.T) {
	const bastionPass = "bastion-only-secret"
	const targetPass = "target-global-secret"

	_, jumpHostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jumpSigner, err := ssh.NewSignerFromKey(jumpHostPriv)
	if err != nil {
		t.Fatal(err)
	}
	jumpFP := ssh.FingerprintSHA256(jumpSigner.PublicKey())

	var mu sync.Mutex
	var jumpPasswordsSeen []string
	jumpCfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			mu.Lock()
			jumpPasswordsSeen = append(jumpPasswordsSeen, string(password))
			mu.Unlock()
			if subtle.ConstantTimeCompare(password, []byte(bastionPass)) == 1 {
				return &ssh.Permissions{}, nil
			}
			return nil, os.ErrPermission
		},
	}
	jumpCfg.AddHostKey(jumpSigner)

	jumpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer jumpLn.Close()
	jumpPort := jumpLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := jumpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sconn, chans, reqs, err := ssh.NewServerConn(c, jumpCfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				ms := &MockServer{}
				for newCh := range chans {
					if newCh.ChannelType() == "direct-tcpip" {
						go ms.handleDirectTCPIP(newCh)
					} else {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}(conn)
		}
	}()

	tmpTarget := t.TempDir()
	targetSrv, err := NewMockServerWithOptions(tmpTarget, func(cmd string) (string, string, int) {
		return "target-ok\n", "", 0
	}, MockServerOptions{
		Password:         targetPass,
		DisablePublicKey: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer targetSrv.Close()

	netState := state.NewNetwork("jump-pass-isolation", state.EngineTypeUSingBox)
	netState.Servers = []state.Server{
		{
			ID:   "bastion",
			Host: "127.0.0.1",
			SSH: state.SSHConfig{
				Port:               jumpPort,
				User:               "ubuntu",
				HostKeyFingerprint: jumpFP,
			},
		},
		{
			ID:   "target",
			Host: targetSrv.Host,
			SSH: state.SSHConfig{
				Port:               targetSrv.Port,
				User:               "root",
				HostKeyFingerprint: targetSrv.Fingerprint,
				ProxyJump:          "bastion",
			},
		},
	}

	// Set only global UVPNET_SSH_PASSWORD; bastion must NEVER receive targetPass.
	t.Setenv("UVPNET_SSH_PASSWORD", targetPass)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = Dial(ctx, targetSrv.Host, netState.Servers[1].SSH, DialOptions{
		ServerID:     "target",
		JumpResolver: NewJumpResolver(netState),
	})
	if err == nil {
		t.Fatal("expected Dial to fail when bastion has no credentials")
	}
	mu.Lock()
	for _, seen := range jumpPasswordsSeen {
		if seen == targetPass {
			mu.Unlock()
			t.Fatalf("SECURITY FAILURE: global UVPNET_SSH_PASSWORD leaked to proxy_jump bastion")
		}
	}
	mu.Unlock()

	// Setting per-server UVPNET_SSH_PASSWORD_BASTION succeeds while target uses global UVPNET_SSH_PASSWORD.
	t.Setenv("UVPNET_SSH_PASSWORD_BASTION", bastionPass)
	cli, err := Dial(ctx, targetSrv.Host, netState.Servers[1].SSH, DialOptions{
		ServerID:     "target",
		JumpResolver: NewJumpResolver(netState),
	})
	if err != nil {
		t.Fatalf("expected Dial via bastion with per-server env to succeed: %v", err)
	}
	defer cli.Close()
	res, err := cli.Run(ctx, "echo ok")
	if err != nil || strings.TrimSpace(res.Stdout) != "target-ok" {
		t.Fatalf("unexpected Run result: res=%+v err=%v", res, err)
	}
}
