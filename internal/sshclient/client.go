package sshclient

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/net/proxy"
)

const (
	DefaultConnectTimeout = 15 * time.Second
)

// ExecResult captures stdout, stderr, and exit code of a remote command.
type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner abstracts remote SSH/SFTP operations for production and testing.
type Runner interface {
	Host() string
	User() string
	Run(ctx context.Context, cmd string) (*ExecResult, error)
	RunSudo(ctx context.Context, cmd string) (*ExecResult, error)
	UploadBytes(ctx context.Context, remotePath string, data []byte, perm fs.FileMode) error
	UploadFile(ctx context.Context, localPath, remotePath string, perm fs.FileMode) error
	DownloadBytes(ctx context.Context, remotePath string) ([]byte, error)
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

// JumpResolver resolves a ProxyJump target (server ID in network.json) into its host and SSHConfig.
// Requiring resolution through pinned state guarantees jump hosts also enforce strict host key pinning.
type JumpResolver func(jumpRef string) (host string, cfg state.SSHConfig, err error)

// DialOptions configures SSH connection behavior.
type DialOptions struct {
	Timeout          time.Duration
	JumpResolver     JumpResolver
	ServerID         string // optional server ID for resolving UVPNET_SSH_PASSWORD_<SANITIZED_ID>
	Password         string // optional runtime password override (e.g. from --ask-pass)
	PasswordResolver func(serverID, user, host string, cfg state.SSHConfig) (string, error)
}

// Client is a live SSH/SFTP session pinned to a verified SHA-256 host key.
type Client struct {
	host        string
	user        string
	sshClient   *ssh.Client
	jumpClients []*ssh.Client
	agentConn   net.Conn
	sudoPass    []byte
}

var _ Runner = (*Client)(nil)

// SSHPasswordEnvVar returns the per-server environment variable name
// (e.g. "ru-vps" -> "UVPNET_SSH_PASSWORD_RU_VPS").
func SSHPasswordEnvVar(serverID string) string {
	if strings.TrimSpace(serverID) == "" {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("UVPNET_SSH_PASSWORD_")
	for i := 0; i < len(serverID); i++ {
		c := serverID[i]
		switch {
		case c >= 'a' && c <= 'z':
			sb.WriteByte(c - ('a' - 'A'))
		case (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
			sb.WriteByte(c)
		default:
			sb.WriteByte('_')
		}
	}
	return sb.String()
}

func resolveSSHPassword(serverID, user, host string, cfg state.SSHConfig, opts DialOptions, isTargetHop bool) (string, error) {
	if isTargetHop && opts.Password != "" {
		return opts.Password, nil
	}
	if envName := SSHPasswordEnvVar(serverID); envName != "" {
		if v := os.Getenv(envName); v != "" {
			return v, nil
		}
	}
	if isTargetHop {
		if v := os.Getenv("UVPNET_SSH_PASSWORD"); v != "" {
			return v, nil
		}
	}
	if cfg.Password != "" {
		return cfg.Password, nil
	}
	if opts.PasswordResolver != nil {
		return opts.PasswordResolver(serverID, user, host, cfg)
	}
	return "", nil
}

// PinnedHostKeyCallback returns an ssh.HostKeyCallback that strictly enforces the exact
// OpenSSH SHA-256 fingerprint (format "SHA256:<unpadded-base64>") using constant-time comparison.
// Unpinned or permissive host-key callbacks are forbidden across the entire codebase.
func PinnedHostKeyCallback(expectedFingerprint string) (ssh.HostKeyCallback, error) {
	if err := crypto.ValidateSSHHostFingerprint(expectedFingerprint); err != nil {
		return nil, fmt.Errorf("invalid pinned host_key_fingerprint: %w", err)
	}
	expectedBytes := []byte(expectedFingerprint)
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		actual := ssh.FingerprintSHA256(key)
		if subtle.ConstantTimeCompare([]byte(actual), expectedBytes) != 1 {
			return fmt.Errorf(
				"SSH host key mismatch for %s (%s): expected %s, got %s (possible MitM attack — connection aborted)",
				hostname, remote.String(), expectedFingerprint, actual,
			)
		}
		return nil
	}, nil
}

// ShellQuote safely single-quotes a string for POSIX sh.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Dial connects to host using strict host key pinning, key_path / ssh-agent authentication,
// and optional ProxyJump (pinned server reference) or SOCKS5 proxy transport.
func Dial(ctx context.Context, host string, cfg state.SSHConfig, opts DialOptions) (*Client, error) {
	return dialRecursive(ctx, host, cfg, opts, 0)
}

func dialRecursive(ctx context.Context, host string, cfg state.SSHConfig, opts DialOptions, depth int) (*Client, error) {
	if depth > 4 {
		return nil, errors.New("ProxyJump depth exceeded maximum of 4 hops")
	}
	if strings.TrimSpace(host) == "" {
		return nil, errors.New("SSH host is empty")
	}
	if strings.TrimSpace(cfg.User) == "" {
		return nil, errors.New("SSH user is empty")
	}
	if strings.TrimSpace(cfg.ProxyJump) != "" && strings.TrimSpace(cfg.SOCKS5Proxy) != "" {
		return nil, errors.New("proxy_jump and socks5_proxy cannot be configured simultaneously")
	}
	port := cfg.Port
	if port <= 0 {
		port = 22
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultConnectTimeout
	}

	hostKeyCB, err := PinnedHostKeyCallback(cfg.HostKeyFingerprint)
	if err != nil {
		return nil, err
	}

	password, err := resolveSSHPassword(opts.ServerID, cfg.User, host, cfg, opts, depth == 0)
	if err != nil {
		return nil, err
	}

	authMethods, agentConn, err := buildAuthMethods(cfg.KeyPath, password)
	if err != nil {
		return nil, err
	}
	cleanupAgent := true
	defer func() {
		if cleanupAgent && agentConn != nil {
			_ = agentConn.Close()
		}
	}()

	sshCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
		Timeout:         timeout,
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))

	var rawConn net.Conn
	var jumpClients []*ssh.Client

	hasJump := strings.TrimSpace(cfg.ProxyJump) != ""
	hasSOCKS := strings.TrimSpace(cfg.SOCKS5Proxy) != ""
	if hasJump && hasSOCKS {
		return nil, errors.New("proxy_jump and socks5_proxy cannot be configured simultaneously")
	}

	switch {
	case hasJump:
		if opts.JumpResolver == nil {
			return nil, fmt.Errorf("proxy_jump %q configured but no JumpResolver provided", cfg.ProxyJump)
		}
		jHost, jCfg, err := opts.JumpResolver(cfg.ProxyJump)
		if err != nil {
			return nil, fmt.Errorf("resolve proxy_jump %q: %w", cfg.ProxyJump, err)
		}
		jumpOpts := opts
		jumpOpts.ServerID = cfg.ProxyJump
		jumpOpts.Password = ""
		jump, err := dialRecursive(ctx, jHost, jCfg, jumpOpts, depth+1)
		if err != nil {
			return nil, fmt.Errorf("connect proxy_jump %q: %w", cfg.ProxyJump, err)
		}
		jumpClients = append(jumpClients, jump.jumpClients...)
		jumpClients = append(jumpClients, jump.sshClient)
		if jump.agentConn != nil {
			_ = jump.agentConn.Close()
		}
		zeroBytes(jump.sudoPass)

		rawConn, err = dialViaJump(ctx, jump.sshClient, targetAddr, timeout)
		if err != nil {
			closeSSHClients(jumpClients)
			return nil, fmt.Errorf("dial %s via proxy_jump %q: %w", targetAddr, cfg.ProxyJump, err)
		}

	case strings.TrimSpace(cfg.SOCKS5Proxy) != "":
		rawConn, err = dialViaSOCKS5(ctx, cfg.SOCKS5Proxy, targetAddr, timeout)
		if err != nil {
			return nil, fmt.Errorf("dial %s via SOCKS5 %q: %w", targetAddr, cfg.SOCKS5Proxy, err)
		}

	default:
		d := net.Dialer{Timeout: timeout}
		rawConn, err = d.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, fmt.Errorf("tcp dial %s: %w", targetAddr, err)
		}
	}

	// Enforce deadline on handshake respecting both ctx and timeout.
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = rawConn.SetDeadline(deadline)

	ncc, chans, reqs, err := ssh.NewClientConn(rawConn, targetAddr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		closeSSHClients(jumpClients)
		return nil, fmt.Errorf("SSH handshake with %s: %w", targetAddr, err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	var sudoPass []byte
	if password != "" {
		sudoPass = []byte(password)
	}
	cleanupAgent = false
	return &Client{
		host:        host,
		user:        cfg.User,
		sshClient:   ssh.NewClient(ncc, chans, reqs),
		jumpClients: jumpClients,
		agentConn:   agentConn,
		sudoPass:    sudoPass,
	}, nil
}

// NewJumpResolver creates a JumpResolver backed by state.Network server IDs.
func NewJumpResolver(netState *state.Network) JumpResolver {
	return func(jumpRef string) (string, state.SSHConfig, error) {
		if netState == nil {
			return "", state.SSHConfig{}, errors.New("network state is nil")
		}
		srv, _ := netState.FindServer(jumpRef)
		if srv == nil {
			return "", state.SSHConfig{}, fmt.Errorf("jump server %q not found in network.json (must reference a server with pinned host_key_fingerprint)", jumpRef)
		}
		return srv.Host, srv.SSH, nil
	}
}

func dialViaJump(ctx context.Context, jump *ssh.Client, targetAddr string, timeout time.Duration) (net.Conn, error) {
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res)
	aborted := make(chan struct{})
	go func() {
		c, err := jump.Dial("tcp", targetAddr)
		select {
		case ch <- res{conn: c, err: err}:
		case <-aborted:
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		close(aborted)
		return nil, ctx.Err()
	case <-timer.C:
		close(aborted)
		return nil, fmt.Errorf("timeout after %s", timeout)
	}
}

func dialViaSOCKS5(ctx context.Context, proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	addr := strings.TrimSpace(proxyAddr)
	var auth *proxy.Auth
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid socks5_proxy URL: %w", err)
		}
		if u.Scheme != "socks5" && u.Scheme != "socks5h" {
			return nil, fmt.Errorf("unsupported proxy scheme %q (expected socks5 or socks5h)", u.Scheme)
		}
		addr = u.Host
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
	}
	baseDialer := &net.Dialer{Timeout: timeout}
	socksDialer, err := proxy.SOCKS5("tcp", addr, auth, baseDialer)
	if err != nil {
		return nil, err
	}
	if cd, ok := socksDialer.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", targetAddr)
	}
	return socksDialer.Dial("tcp", targetAddr)
}

func buildAuthMethods(keyPath, password string) ([]ssh.AuthMethod, net.Conn, error) {
	var methods []ssh.AuthMethod
	var agentConn net.Conn

	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if conn, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
			agentConn = conn
			ag := agent.NewClient(conn)
			methods = append(methods, ssh.PublicKeysCallback(ag.Signers))
		}
	}

	if strings.TrimSpace(keyPath) != "" {
		expanded, err := expandPath(keyPath)
		if err != nil {
			if agentConn != nil {
				_ = agentConn.Close()
			}
			return nil, nil, err
		}
		keyBytes, err := os.ReadFile(expanded)
		if err != nil {
			if agentConn != nil {
				_ = agentConn.Close()
			}
			return nil, nil, fmt.Errorf("read SSH private key %q: %w", expanded, err)
		}
		signer, err := parsePrivateKey(keyBytes)
		zeroBytes(keyBytes)
		if err != nil {
			if agentConn != nil {
				_ = agentConn.Close()
			}
			return nil, nil, fmt.Errorf("parse SSH private key %q: %w", expanded, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if password != "" {
		pw := password
		methods = append(methods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				if len(questions) == 0 {
					return []string{}, nil
				}
				if len(questions) != 1 || len(echos) != 1 || echos[0] {
					return nil, errors.New("refusing to send SSH password to multi-question or echoed keyboard-interactive prompt")
				}
				return []string{pw}, nil
			}),
		)
	}

	if len(methods) == 0 {
		return nil, nil, errors.New("no SSH authentication methods available: set ssh.key_path, ssh.password, SSH_AUTH_SOCK, UVPNET_SSH_PASSWORD, or pass --ask-pass")
	}
	return methods, agentConn, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func parsePrivateKey(keyBytes []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err == nil {
		return signer, nil
	}
	var passMissing *ssh.PassphraseMissingError
	if errors.As(err, &passMissing) {
		pass := os.Getenv("UVPNET_SSH_KEY_PASSPHRASE")
		if pass == "" {
			return nil, errors.New("SSH private key is encrypted; load it into ssh-agent or set UVPNET_SSH_KEY_PASSPHRASE")
		}
		return ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(pass))
	}
	return nil, err
}

func expandPath(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory for %q: %w", p, err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func closeSSHClients(clients []*ssh.Client) {
	for i := len(clients) - 1; i >= 0; i-- {
		if clients[i] != nil {
			_ = clients[i].Close()
		}
	}
}

func (c *Client) Host() string { return c.host }
func (c *Client) User() string { return c.user }

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Run executes a remote command over SSH and returns stdout, stderr, and exit code.
// Non-zero exit codes populate ExecResult.ExitCode and also return a descriptive error.
func (c *Client) Run(ctx context.Context, cmd string) (*ExecResult, error) {
	return c.runWithStdin(ctx, cmd, nil)
}

func (c *Client) runWithStdin(ctx context.Context, cmd string, stdinData []byte) (*ExecResult, error) {
	sess, err := c.sshClient.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open SSH session: %w", err)
	}
	defer sess.Close()

	var stdout, stderr syncBuffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	var stdinDone chan struct{}
	if stdinData != nil {
		stdinPipe, err := sess.StdinPipe()
		if err != nil {
			return nil, fmt.Errorf("open SSH stdin pipe: %w", err)
		}
		stdinDone = make(chan struct{})
		go func() {
			defer close(stdinDone)
			_, _ = stdinPipe.Write(stdinData)
			_ = stdinPipe.Close()
		}()
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()
	if stdinDone != nil {
		defer func() {
			_ = sess.Close()
			<-stdinDone
		}()
	}

	redact := func(s string) string {
		if len(c.sudoPass) == 0 || s == "" {
			return s
		}
		return strings.ReplaceAll(s, string(c.sudoPass), "<redacted>")
	}

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		// Wait briefly for sess.Run goroutine to unwind cleanly after session close.
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return &ExecResult{
			Stdout:   redact(stdout.String()),
			Stderr:   redact(stderr.String()),
			ExitCode: -1,
		}, ctx.Err()
	case err := <-done:
		res := &ExecResult{
			Stdout:   redact(stdout.String()),
			Stderr:   redact(stderr.String()),
			ExitCode: 0,
		}
		if err != nil {
			var exitErr *ssh.ExitError
			if errors.As(err, &exitErr) {
				res.ExitCode = exitErr.ExitStatus()
				return res, fmt.Errorf("remote command exited with code %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
			}
			res.ExitCode = -1
			return res, fmt.Errorf("remote command failed: %w", err)
		}
		return res, nil
	}
}

// RunSudo runs a command with root privileges. If the SSH user is already root,
// it runs directly. If an SSH password was provided for a non-root user, it feeds
// the password via stdin to `sudo -S -p ” -- sh -c` (never in argv or logs);
// otherwise it runs non-interactive `sudo -n -- sh -c`.
func (c *Client) RunSudo(ctx context.Context, cmd string) (*ExecResult, error) {
	if c.user == "root" {
		return c.Run(ctx, cmd)
	}
	if len(c.sudoPass) > 0 {
		wrapped := "sudo -S -p '' -- sh -c " + ShellQuote(cmd)
		stdinBuf := make([]byte, len(c.sudoPass)+1)
		copy(stdinBuf, c.sudoPass)
		stdinBuf[len(c.sudoPass)] = '\n'
		defer zeroBytes(stdinBuf)
		return c.runWithStdin(ctx, wrapped, stdinBuf)
	}
	wrapped := "sudo -n -- sh -c " + ShellQuote(cmd)
	return c.Run(ctx, wrapped)
}

// UploadBytes uploads bytes to remotePath over SFTP and sets file permissions (e.g., 0600).
func (c *Client) UploadBytes(ctx context.Context, remotePath string, data []byte, perm fs.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sftpClient, err := sftp.NewClient(c.sshClient)
	if err != nil {
		return fmt.Errorf("open SFTP subsystem: %w", err)
	}
	defer sftpClient.Close()

	parentDir := path.Dir(remotePath)
	if parentDir != "" && parentDir != "." && parentDir != "/" {
		_ = sftpClient.MkdirAll(parentDir)
	}

	f, err := sftpClient.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("sftp create %q: %w", remotePath, err)
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return fmt.Errorf("sftp chmod %o %q: %w", perm, remotePath, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("sftp write %q: %w", remotePath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("sftp close %q: %w", remotePath, err)
	}
	// Re-apply chmod after close for servers that apply umask on creation.
	if err := sftpClient.Chmod(remotePath, perm); err != nil {
		return fmt.Errorf("sftp enforce chmod %o %q: %w", perm, remotePath, err)
	}
	return nil
}

// UploadFile streams a local file to remotePath over SFTP and sets permissions.
func (c *Client) UploadFile(ctx context.Context, localPath, remotePath string, perm fs.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	src, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open local file %q: %w", localPath, err)
	}
	defer src.Close()

	sftpClient, err := sftp.NewClient(c.sshClient)
	if err != nil {
		return fmt.Errorf("open SFTP subsystem: %w", err)
	}
	defer sftpClient.Close()

	parentDir := path.Dir(remotePath)
	if parentDir != "" && parentDir != "." && parentDir != "/" {
		_ = sftpClient.MkdirAll(parentDir)
	}

	dst, err := sftpClient.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("sftp create %q: %w", remotePath, err)
	}
	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return fmt.Errorf("sftp chmod %o %q: %w", perm, remotePath, err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return fmt.Errorf("sftp stream %q -> %q: %w", localPath, remotePath, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("sftp close %q: %w", remotePath, err)
	}
	if err := sftpClient.Chmod(remotePath, perm); err != nil {
		return fmt.Errorf("sftp enforce chmod %o %q: %w", perm, remotePath, err)
	}
	return nil
}

// DownloadBytes reads a remote file over SFTP.
func (c *Client) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sftpClient, err := sftp.NewClient(c.sshClient)
	if err != nil {
		return nil, fmt.Errorf("open SFTP subsystem: %w", err)
	}
	defer sftpClient.Close()

	f, err := sftpClient.Open(remotePath)
	if err != nil {
		return nil, fmt.Errorf("sftp open %q: %w", remotePath, err)
	}
	defer f.Close()
	return io.ReadAll(f)
}

// DialContext opens a tunneled TCP connection through the SSH server (used e.g. for --via-server WARP registration).
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res)
	aborted := make(chan struct{})
	go func() {
		conn, err := c.sshClient.Dial(network, addr)
		select {
		case ch <- res{conn: conn, err: err}:
		case <-aborted:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		close(aborted)
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}

// Close closes the SSH client, any jump clients, any ssh-agent socket, and zeros any cached sudo password.
func (c *Client) Close() error {
	zeroBytes(c.sudoPass)
	c.sudoPass = nil
	var firstErr error
	if c.sshClient != nil {
		if err := c.sshClient.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	closeSSHClients(c.jumpClients)
	if c.agentConn != nil {
		_ = c.agentConn.Close()
	}
	return firstErr
}
