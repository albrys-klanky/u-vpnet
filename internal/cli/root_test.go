package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func runPhase1CLI(t *testing.T, statePath string, args ...string) string {
	t.Helper()
	var out, errBuf bytes.Buffer
	app := NewApp("test", "phase1")
	app.Out = &out
	app.Err = &errBuf
	cmd := app.NewRootCmd()
	cmd.SetArgs(append([]string{"--state", statePath}, args...))
	if err := cmd.Execute(); err != nil {
		t.Fatalf("awgmesh %v failed: %v\nstdout:\n%s\nstderr:\n%s", args, err, out.String(), errBuf.String())
	}
	return out.String()
}

func TestPhase1InitValidateAndGraph(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "network.json")

	initOut := runPhase1CLI(t, statePath, "init", "--name", "phase1-net")
	if !strings.Contains(initOut, "Initialized") || !strings.Contains(initOut, "u-sing-box") {
		t.Fatalf("unexpected init output: %s", initOut)
	}

	valOut := runPhase1CLI(t, statePath, "validate")
	if !strings.Contains(valOut, "OK:") {
		t.Fatalf("unexpected validate output: %s", valOut)
	}

	asciiOut := runPhase1CLI(t, statePath, "graph", "--format", "ascii")
	if !strings.Contains(asciiOut, "Network: phase1-net") {
		t.Fatalf("unexpected ascii graph output: %s", asciiOut)
	}

	dotOut := runPhase1CLI(t, statePath, "graph", "--format", "dot")
	if !strings.Contains(dotOut, "digraph awgmesh") {
		t.Fatalf("unexpected dot graph output: %s", dotOut)
	}
}
