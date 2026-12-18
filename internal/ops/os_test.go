package ops

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

func TestOpsOSLifecycleAgainstMockSSH(t *testing.T) {
	tmp := t.TempDir()
	var rebooted atomic.Bool

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "OS_PRETTY=") && strings.Contains(c, "SERVICE="):
			return strings.Join([]string{
				"OS_PRETTY=Ubuntu 24.04.2 LTS",
				"KERNEL=6.8.0-52-generic",
				"ARCH=x86_64",
				"UPTIME=up 14 days, 3 hours",
				"LOAD=0.12 0.08 0.05",
				"MEM=420Mi/2.0Gi",
				"DISK=4.2G/25G (18%)",
				"SERVICE=active",
				"REBOOT=yes",
			}, "\n") + "\n", "", 0

		case strings.Contains(c, "OS_ID=") && strings.Contains(c, "OS_VERSION="):
			return strings.Join([]string{
				"ARCH=x86_64",
				"KERNEL=6.8.0-52-generic",
				"HOSTNAME=ru-vps",
				"OS_ID=ubuntu",
				"OS_VERSION=24.04",
				"OS_PRETTY=Ubuntu 24.04.2 LTS",
			}, "\n") + "\n", "", 0

		case strings.Contains(c, "apt-get -s upgrade"):
			return strings.Join([]string{
				"---UPGRADABLE---",
				"Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])",
				"Inst curl [8.5.0-2ubuntu10.5] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64])",
				"---REBOOT---",
				"yes",
			}, "\n") + "\n", "", 0

		case strings.Contains(c, "--force-confold"):
			return "2 upgraded, 0 newly installed, 0 to remove.\n---REBOOT---\nyes\n", "", 0

		case strings.Contains(c, "boot_id"):
			if rebooted.Load() {
				return "22222222-2222-2222-2222-222222222222\n", "", 0
			}
			return "11111111-1111-1111-1111-111111111111\n", "", 0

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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sshCfg := state.SSHConfig{
		Port:               srv.Port,
		User:               "ubuntu",
		KeyPath:            srv.ClientKey,
		HostKeyFingerprint: srv.Fingerprint,
	}
	dialFn := func(dctx context.Context) (sshclient.Runner, error) {
		return sshclient.Dial(dctx, srv.Host, sshCfg, sshclient.DialOptions{})
	}

	runner, err := dialFn(ctx)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer runner.Close()

	// 1. ProbeServer
	probe, err := ProbeServer(ctx, runner)
	if err != nil {
		t.Fatalf("ProbeServer: %v", err)
	}
	if !probe.IsUbuntuLTS || !probe.IsAMD64 || probe.OSVersion != "24.04" {
		t.Fatalf("unexpected probe result: %+v", probe)
	}

	// 2. GetServerStatus
	st, err := GetServerStatus(ctx, "ru-vps", runner)
	if err != nil {
		t.Fatalf("GetServerStatus: %v", err)
	}
	if st.ProxyService != "active" || !st.RebootRequired || st.Kernel != "6.8.0-52-generic" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 3. CheckUpdates
	upd, err := CheckUpdates(ctx, "ru-vps", runner)
	if err != nil {
		t.Fatalf("CheckUpdates: %v", err)
	}
	if upd.UpgradableCount != 2 || upd.SecurityCount != 1 || !upd.RebootRequired {
		t.Fatalf("unexpected updates info: %+v", upd)
	}

	// 4. ApplyUpdates
	applied, err := ApplyUpdates(ctx, "ru-vps", runner)
	if err != nil {
		t.Fatalf("ApplyUpdates: %v", err)
	}
	if !applied.RebootRequired || !strings.Contains(applied.UpgradedOutput, "2 upgraded") {
		t.Fatalf("unexpected apply result: %+v", applied)
	}

	// 5. RebootServer (observes boot_id change)
	if err := RebootServer(ctx, "ru-vps", runner, dialFn, RebootOptions{
		WaitTimeout:  5 * time.Second,
		PollInterval: 50 * time.Millisecond,
		InitialDelay: 50 * time.Millisecond,
	}); err != nil {
		t.Fatalf("RebootServer: %v", err)
	}
	if !rebooted.Load() {
		t.Fatal("expected reboot command to be invoked")
	}
}

func TestApplyUpdatesOptionsAndLastMarker(t *testing.T) {
	tmp := t.TempDir()
	var seenAutoremove atomic.Bool
	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		if strings.Contains(c, "autoremove") {
			seenAutoremove.Store(true)
		}
		// Include a fake ---REBOOT--- marker inside package output before the real trailing marker.
		return "Unpacking pkg\n---REBOOT---\nyes\nDone\n---REBOOT---\nno\n", "", 0
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runner, err := sshclient.Dial(ctx, srv.Host, state.SSHConfig{
		Port:               srv.Port,
		User:               "ubuntu",
		KeyPath:            srv.ClientKey,
		HostKeyFingerprint: srv.Fingerprint,
	}, sshclient.DialOptions{})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer runner.Close()

	res, err := ApplyUpdates(ctx, "s1", runner)
	if err != nil {
		t.Fatalf("ApplyUpdates: %v", err)
	}
	if seenAutoremove.Load() {
		t.Fatal("default ApplyUpdates must not run apt-get autoremove")
	}
	if res.RebootRequired {
		t.Fatal("expected LastIndex marker 'no' to win over earlier 'yes' in output")
	}

	if _, err := ApplyUpdates(ctx, "s1", runner, ApplyUpdatesOptions{Autoremove: true}); err != nil {
		t.Fatalf("ApplyUpdates(Autoremove=true): %v", err)
	}
	if !seenAutoremove.Load() {
		t.Fatal("expected apt-get autoremove when Autoremove=true")
	}
}

func TestRebootServerStrictChecks(t *testing.T) {
	t.Run("fails when sudo reboot returns non-zero exit code", func(t *testing.T) {
		tmp := t.TempDir()
		srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
			c := sshclient.StripSudoWrapper(cmd)
			if strings.Contains(c, "boot_id") {
				return "1111\n", "", 0
			}
			if strings.Contains(c, "reboot") {
				return "", "sudo: a password is required\n", 1
			}
			return "", "", 0
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cfg := state.SSHConfig{Port: srv.Port, User: "ubuntu", KeyPath: srv.ClientKey, HostKeyFingerprint: srv.Fingerprint}
		dialFn := func(dctx context.Context) (sshclient.Runner, error) {
			return sshclient.Dial(dctx, srv.Host, cfg, sshclient.DialOptions{})
		}
		runner, err := dialFn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer runner.Close()

		err = RebootServer(ctx, "s1", runner, dialFn, RebootOptions{
			WaitTimeout:  200 * time.Millisecond,
			PollInterval: 20 * time.Millisecond,
			InitialDelay: 10 * time.Millisecond,
		})
		if err == nil || !strings.Contains(err.Error(), "trigger reboot") {
			t.Fatalf("expected trigger reboot failure on sudo exit 1, got: %v", err)
		}
	})

	t.Run("fails when boot_id never changes and no downtime observed", func(t *testing.T) {
		tmp := t.TempDir()
		srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
			c := sshclient.StripSudoWrapper(cmd)
			if strings.Contains(c, "boot_id") {
				return "same-boot-id\n", "", 0
			}
			return "", "", 0
		})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cfg := state.SSHConfig{Port: srv.Port, User: "ubuntu", KeyPath: srv.ClientKey, HostKeyFingerprint: srv.Fingerprint}
		dialFn := func(dctx context.Context) (sshclient.Runner, error) {
			return sshclient.Dial(dctx, srv.Host, cfg, sshclient.DialOptions{})
		}
		runner, err := dialFn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer runner.Close()

		err = RebootServer(ctx, "s1", runner, dialFn, RebootOptions{
			WaitTimeout:  120 * time.Millisecond,
			PollInterval: 25 * time.Millisecond,
			InitialDelay: 10 * time.Millisecond,
		})
		if err == nil || !strings.Contains(err.Error(), "did not come back") {
			t.Fatalf("expected reboot verification timeout when boot_id unchanged, got: %v", err)
		}
	})
}

func TestBootstrapSSHKey(t *testing.T) {
	tmp := t.TempDir()
	var ranCmd string
	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		ranCmd = cmd
		return "ADDED\n", "", 0
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	runner, err := sshclient.Dial(ctx, srv.Host, state.SSHConfig{
		Port:               srv.Port,
		User:               "ubuntu",
		KeyPath:            srv.ClientKey,
		HostKeyFingerprint: srv.Fingerprint,
	}, sshclient.DialOptions{})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer runner.Close()

	// Reject private key or garbage
	if _, err := BootstrapSSHKey(ctx, runner, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n...")); err == nil {
		t.Fatal("expected private key to be rejected by BootstrapSSHKey")
	}
	if _, err := BootstrapSSHKey(ctx, runner, []byte("not-a-key")); err == nil {
		t.Fatal("expected garbage key to be rejected by BootstrapSSHKey")
	}

	const validPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@u-vpnet"
	fp, err := BootstrapSSHKey(ctx, runner, []byte(validPub))
	if err != nil {
		t.Fatalf("BootstrapSSHKey: %v", err)
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("expected SHA256: fingerprint return value, got %q", fp)
	}
	if !strings.Contains(ranCmd, "authorized_keys") || !strings.Contains(ranCmd, "chmod 700") || !strings.Contains(ranCmd, "chmod 600") || !strings.Contains(ranCmd, "tail -c1") {
		t.Fatalf("expected secure authorized_keys installation script with trailing-newline guard, got: %s", ranCmd)
	}
}
