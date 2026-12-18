package sshclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// MockExecHandler handles incoming SSH exec requests on a local MockServer.
type MockExecHandler func(cmd string) (stdout, stderr string, exitCode int)

// MockExecStdinHandler handles incoming SSH exec requests that also receive stdin (e.g. sudo -S).
type MockExecStdinHandler func(cmd, stdin string) (stdout, stderr string, exitCode int)

// MockServerOptions customizes authentication modes on a MockServer.
type MockServerOptions struct {
	Password            string               // if non-empty, enables password auth
	KeyboardInteractive bool                 // if true (with Password != ""), enables PAM keyboard-interactive auth
	DisablePublicKey    bool                 // if true, rejects public key auth to test password-only servers
	ExecWithStdin       MockExecStdinHandler // optional handler receiving stdin on sudo -S exec sessions
}

// MockServer is an in-process real SSH + SFTP + TCP-forwarding server for deterministic integration tests.
type MockServer struct {
	Host        string
	Port        int
	Fingerprint string
	ClientKey   string // path to temporary OpenSSH Ed25519 private key accepted by this mock server
	SFTPRoot    string

	mu           sync.Mutex
	listener     net.Listener
	handler      MockExecHandler
	stdinHandler MockExecStdinHandler
	commands     []string
	closed       bool
	wg           sync.WaitGroup
}

// NewMockServer starts a local SSH + SFTP server bound to 127.0.0.1:0 with an ephemeral Ed25519 host key
// and writes an authorized ephemeral Ed25519 client private key into tempDir.
func NewMockServer(tempDir string, handler MockExecHandler) (*MockServer, error) {
	return NewMockServerWithOptions(tempDir, handler, MockServerOptions{})
}

// NewMockServerWithOptions starts a local SSH + SFTP server with custom authentication options.
func NewMockServerWithOptions(tempDir string, handler MockExecHandler, opts MockServerOptions) (*MockServer, error) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mock host key: %w", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		return nil, fmt.Errorf("host signer: %w", err)
	}

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mock client key: %w", err)
	}
	sshClientPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		return nil, fmt.Errorf("client public key: %w", err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(clientPriv, "mock-test-key")
	if err != nil {
		return nil, fmt.Errorf("marshal client key: %w", err)
	}
	keyPath := filepath.Join(tempDir, "mock_id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		return nil, fmt.Errorf("write mock client key: %w", err)
	}

	sftpRoot := filepath.Join(tempDir, "sftp-root")
	if err := os.MkdirAll(sftpRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create sftp root: %w", err)
	}

	authKeyBytes := sshClientPub.Marshal()
	srvCfg := &ssh.ServerConfig{}
	if !opts.DisablePublicKey {
		srvCfg.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(authKeyBytes) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown public key for %q", conn.User())
		}
	}
	if opts.Password != "" {
		expectedPass := []byte(opts.Password)
		if !opts.KeyboardInteractive {
			srvCfg.PasswordCallback = func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				if subtle.ConstantTimeCompare(password, expectedPass) == 1 {
					return &ssh.Permissions{}, nil
				}
				return nil, fmt.Errorf("invalid password for %q", conn.User())
			}
		} else {
			srvCfg.KeyboardInteractiveCallback = func(conn ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				answers, err := challenge(conn.User(), "", []string{"Password: "}, []bool{false})
				if err != nil {
					return nil, err
				}
				if len(answers) == 1 && subtle.ConstantTimeCompare([]byte(answers[0]), expectedPass) == 1 {
					return &ssh.Permissions{}, nil
				}
				return nil, fmt.Errorf("invalid keyboard-interactive password for %q", conn.User())
			}
		}
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen mock ssh: %w", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)

	ms := &MockServer{
		Host:         "127.0.0.1",
		Port:         tcpAddr.Port,
		Fingerprint:  ssh.FingerprintSHA256(hostSigner.PublicKey()),
		ClientKey:    keyPath,
		SFTPRoot:     sftpRoot,
		listener:     ln,
		handler:      handler,
		stdinHandler: opts.ExecWithStdin,
	}

	ms.wg.Add(1)
	go ms.acceptLoop(srvCfg)
	return ms, nil
}

// Commands returns a copy of all exec commands received by the mock server.
func (m *MockServer) Commands() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.commands))
	copy(out, m.commands)
	return out
}

// SetHandler swaps the exec command handler safely at runtime (e.g., for reboot simulation).
func (m *MockServer) SetHandler(h MockExecHandler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handler = h
}

// Close shuts down the mock SSH server listener.
func (m *MockServer) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	err := m.listener.Close()
	m.wg.Wait()
	return err
}

func (m *MockServer) acceptLoop(cfg *ssh.ServerConfig) {
	defer m.wg.Done()
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			return
		}
		go m.handleConn(conn, cfg)
	}
}

func (m *MockServer) handleConn(rawConn net.Conn, cfg *ssh.ServerConfig) {
	defer rawConn.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		switch newCh.ChannelType() {
		case "session":
			ch, requests, err := newCh.Accept()
			if err != nil {
				continue
			}
			go m.handleSession(ch, requests)
		case "direct-tcpip":
			go m.handleDirectTCPIP(newCh)
		default:
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

type directTCPIPData struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func (m *MockServer) handleDirectTCPIP(newCh ssh.NewChannel) {
	var d directTCPIPData
	if err := ssh.Unmarshal(newCh.ExtraData(), &d); err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
		return
	}
	dest := net.JoinHostPort(d.DestAddr, strconv.Itoa(int(d.DestPort)))
	targetConn, err := net.Dial("tcp", dest)
	if err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		_ = targetConn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, ch)
		if tc, ok := targetConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, targetConn)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	_ = targetConn.Close()
	_ = ch.Close()
}

func (m *MockServer) handleSession(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	for req := range requests {
		switch req.Type {
		case "exec":
			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				continue
			}
			cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
			cmd := string(req.Payload[4 : 4+cmdLen])
			_ = req.Reply(true, nil)

			m.mu.Lock()
			m.commands = append(m.commands, cmd)
			h := m.handler
			sh := m.stdinHandler
			m.mu.Unlock()

			stdout, stderr, code := "", "", 0
			if strings.HasPrefix(cmd, "sudo -S ") {
				inBytes, _ := io.ReadAll(io.LimitReader(ch, 4096))
				if sh != nil {
					stdout, stderr, code = sh(cmd, string(inBytes))
				} else if h != nil {
					stdout, stderr, code = h(cmd)
				}
			} else if h != nil {
				stdout, stderr, code = h(cmd)
			}
			if stdout != "" {
				_, _ = io.WriteString(ch, stdout)
			}
			if stderr != "" {
				_, _ = io.WriteString(ch.Stderr(), stderr)
			}
			var status [4]byte
			binary.BigEndian.PutUint32(status[:], uint32(code))
			_, _ = ch.SendRequest("exit-status", false, status[:])
			_ = ch.CloseWrite()
			return

		case "subsystem":
			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				continue
			}
			subLen := binary.BigEndian.Uint32(req.Payload[:4])
			sub := string(req.Payload[4 : 4+subLen])
			if sub != "sftp" {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(m.SFTPRoot))
			if err != nil {
				return
			}
			_ = srv.Serve()
			return

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// GenerateRandomFingerprint creates a valid but unrelated SHA256:... SSH host key fingerprint for MitM tests.
func GenerateRandomFingerprint() (string, error) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(sshPub), nil
}

// StripSudoWrapper strips `sudo -n -- sh -c '...'` or `sudo -S -p ” -- sh -c '...'` if present, helpful in mock handlers.
func StripSudoWrapper(cmd string) string {
	for _, prefix := range []string{"sudo -n -- sh -c '", "sudo -S -p '' -- sh -c '"} {
		if strings.HasPrefix(cmd, prefix) && strings.HasSuffix(cmd, "'") {
			inner := cmd[len(prefix) : len(cmd)-1]
			return strings.ReplaceAll(inner, `'\''`, `'`)
		}
	}
	return cmd
}
