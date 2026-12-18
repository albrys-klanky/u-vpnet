package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/compiler/usingbox"
	"github.com/albrys-klanky/u-vpnet/internal/sshclient"
)

func TestDoctorStateAndLiveServer(t *testing.T) {
	tmp := t.TempDir()
	remoteRoot := filepath.Join(tmp, "remote")
	paths := ProxyPaths{
		BinaryPath:  filepath.Join(remoteRoot, "usr/local/bin/u-sing-box"),
		ConfigDir:   filepath.Join(remoteRoot, "etc/u-sing-box"),
		ConfigPath:  filepath.Join(remoteRoot, "etc/u-sing-box/config.json"),
		ServiceName: "u-sing-box",
	}
	_ = os.MkdirAll(paths.ConfigDir, 0o700)

	srv, err := sshclient.NewMockServer(tmp, func(cmd string) (string, string, int) {
		c := sshclient.StripSudoWrapper(cmd)
		switch {
		case strings.Contains(c, "OS_ID="):
			return "ARCH=x86_64\nKERNEL=6.8.0-52-generic\nHOSTNAME=ru-vps\nOS_ID=ubuntu\nOS_VERSION=24.04\nOS_PRETTY=Ubuntu 24.04.2 LTS\n", "", 0
		case strings.Contains(c, " version "):
			return "sing-box version 1.14.9-u.1\n", "", 0
		case strings.HasPrefix(c, "systemctl is-active "):
			return "active\n", "", 0
		case strings.Contains(c, "ss -uln"):
			return "UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n", "", 0
		case strings.Contains(c, "reboot-required"):
			return "no\n", "", 0
		default:
			return "", "", 0
		}
	})
	if err != nil {
		t.Fatalf("NewMockServer: %v", err)
	}
	defer srv.Close()

	netState := buildPhase4TestNetwork(t, srv.Host, srv.Port, srv.ClientKey, srv.Fingerprint)
	comp := usingbox.New()

	// Write compiled config so drift check reports IN SYNC
	compiled, err := comp.CompileServer(netState, "ru-vps")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	_ = os.WriteFile(paths.ConfigPath, compiled, 0o600)

	stateRep := DiagnoseState(netState, comp)
	if !stateRep.OK {
		t.Fatalf("expected offline DiagnoseState OK, got %+v", stateRep)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	runner, err := sshclient.Dial(ctx, srv.Host, netState.Servers[0].SSH, sshclient.DialOptions{})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer runner.Close()

	liveRep := DiagnoseServer(ctx, netState, "ru-vps", comp, runner, DiagnoseOptions{Paths: paths})
	if !liveRep.OK {
		t.Fatalf("expected live DiagnoseServer OK, got %+v", liveRep)
	}
}

func TestParseListeningUDPPortsExactMatch(t *testing.T) {
	ssOutput := strings.Join([]string{
		"State  Recv-Q Send-Q Local Address:Port   Peer Address:Port",
		"UNCONN 0      0      0.0.0.0:51820        0.0.0.0:*",
		"UNCONN 0      0      [2001:db8:5182::1]:443 [::]:*",
		"UNCONN 0      0      *:2408               *:*",
		"UNCONN 0      0      [::]:5353            [::]:*",
		"UNCONN 0      0      127.0.0.1%lo:9000    0.0.0.0:*",
	}, "\n")

	ports := parseListeningUDPPorts(ssOutput)
	for _, want := range []int{51820, 443, 2408, 5353, 9000} {
		if !ports[want] {
			t.Errorf("expected port %d to be detected, got %v", want, ports)
		}
	}
	// Crucial: port 5182 must NOT falsely match 0.0.0.0:51820 or IPv6 hex [2001:db8:5182::1]:443!
	if ports[5182] {
		t.Fatalf("port 5182 falsely matched substring in ss output: %v", ports)
	}
}
