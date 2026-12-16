package cli

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/ops"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
)

func TestPhase3ServerCLIAgainstMockSSH(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "network.json")
	var rebooted atomic.Bool

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "OS_PRETTY=") && strings.Contains(c, "SERVICE="):
			return "OS_PRETTY=Ubuntu 24.04.2 LTS\nKERNEL=6.8.0-52-generic\nARCH=x86_64\nUPTIME=up 5 days\nLOAD=0.10 0.05 0.01\nMEM=300Mi/1.0Gi\nDISK=3G/20G (15%)\nSERVICE=active\nREBOOT=no\n", "", 0
		case strings.Contains(c, "OS_ID="):
			return "ARCH=x86_64\nKERNEL=6.8.0-52-generic\nHOSTNAME=ru-vps\nOS_ID=ubuntu\nOS_VERSION=24.04\nOS_PRETTY=Ubuntu 24.04.2 LTS\n", "", 0
		case strings.Contains(c, "apt-get -s upgrade"):
			return "---UPGRADABLE---\nInst libssl3t64 [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\n---REBOOT---\nno\n", "", 0
		case strings.Contains(c, "--force-confold"):
			return "1 upgraded.\n---REBOOT---\nno\n", "", 0
		case strings.Contains(c, "boot_id"):
			if rebooted.Load() {
				return "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb\n", "", 0
			}
			return "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n", "", 0
		case strings.Contains(c, "reboot"):
			rebooted.Store(true)
			return "", "", 0
		default:
			return "ok\n", "", 0
		}
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	runCLI := func(args ...string) (string, error) {
		var out, errBuf bytes.Buffer
		app := NewApp("test", "phase3")
		app.Out = &out
		app.Err = &errBuf
		app.RebootOptsOverride = &ops.RebootOptions{
			WaitTimeout:  5 * time.Second,
			PollInterval: 50 * time.Millisecond,
			InitialDelay: 50 * time.Millisecond,
		}
		cmd := app.NewRootCmd()
		cmd.SetArgs(append([]string{"--state", stateFile}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	if _, err := runCLI("init", "--name", "p3-net"); err != nil {
		t.Fatalf("init: %v", err)
	}

	// Add server with --probe (real SSH connection to local mock server with pinned fingerprint)
	out, err := runCLI("server", "add", "ru-vps",
		"--host", srv.Host,
		"--port", strconv.Itoa(srv.Port),
		"--user", "ubuntu",
		"--key-path", srv.ClientKey,
		"--fingerprint", srv.Fingerprint,
		"--role", "entry",
		"--probe",
	)
	if err != nil {
		t.Fatalf("server add --probe: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Ubuntu 24.04.2 LTS") {
		t.Fatalf("expected Ubuntu probe output, got:\n%s", out)
	}

	// Negative test: adding server with wrong fingerprint + --probe MUST fail (MitM protection)
	wrongFP, _ := sshclient.GenerateRandomFingerprint()
	if _, err := runCLI("server", "add", "bad-vps",
		"--host", srv.Host,
		"--port", strconv.Itoa(srv.Port),
		"--user", "ubuntu",
		"--key-path", srv.ClientKey,
		"--fingerprint", wrongFP,
		"--probe",
	); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("expected MitM host key mismatch error, got: %v", err)
	}

	// server list
	out, err = runCLI("server", "list")
	if err != nil || !strings.Contains(out, "ru-vps") {
		t.Fatalf("server list: err=%v out=%s", err, out)
	}

	// Add an inbound so ru-vps has a private_key and header_protection_key, then verify server list --json redacts them.
	if _, err := runCLI("inbound", "add", "ru-vps", "ru-awg-in", "--port", "51820", "--subnet", "10.10.0.0/24", "--mode", "awg31"); err != nil {
		t.Fatalf("inbound add: %v", err)
	}
	jsonOut, err := runCLI("server", "list", "--json")
	if err != nil {
		t.Fatalf("server list --json: %v", err)
	}
	if !strings.Contains(jsonOut, `"<redacted>"`) {
		t.Fatalf("expected redacted secrets in server list --json:\n%s", jsonOut)
	}
	jsonShowOut, err := runCLI("server", "list", "--json", "--show-secrets")
	if err != nil {
		t.Fatalf("server list --json --show-secrets: %v", err)
	}
	if strings.Contains(jsonShowOut, `"<redacted>"`) {
		t.Fatalf("expected unredacted secrets with --show-secrets:\n%s", jsonShowOut)
	}

	// server status --all
	out, err = runCLI("server", "status", "--all")
	if err != nil || !strings.Contains(out, "u-sing-box=active") {
		t.Fatalf("server status: err=%v out=%s", err, out)
	}

	// server updates check ru-vps
	out, err = runCLI("server", "updates", "check", "ru-vps")
	if err != nil || !strings.Contains(out, "1 upgradable (1 security)") {
		t.Fatalf("server updates check: err=%v out=%s", err, out)
	}

	// server updates apply ru-vps
	out, err = runCLI("server", "updates", "apply", "ru-vps")
	if err != nil || !strings.Contains(out, "Applied updates on ru-vps") {
		t.Fatalf("server updates apply: err=%v out=%s", err, out)
	}

	// server reboot ru-vps
	out, err = runCLI("server", "reboot", "ru-vps")
	if err != nil || !strings.Contains(out, "back online") {
		t.Fatalf("server reboot: err=%v out=%s", err, out)
	}

	// server remove ru-vps
	if _, err := runCLI("server", "remove", "ru-vps"); err != nil {
		t.Fatalf("server remove: %v", err)
	}
}
