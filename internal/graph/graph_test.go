package graph

import (
	"strings"
	"testing"

	"github.com/albrys-klanky/u-vpnet/internal/state"
)

func TestRenderDOTEscapesSpecialCharacters(t *testing.T) {
	net := state.NewNetwork(`net "quoted"\nline`, state.EngineTypeUSingBox)
	net.Servers = []state.Server{
		{
			ID:   `srv"1`,
			Role: "entry",
			Host: "198.51.100.10\ninjected",
			Inbounds: []state.Inbound{
				{ID: "in1", ListenPort: 51820, ObfuscationMode: state.ObfuscationAWG31},
			},
			Outbounds: []state.Outbound{
				{ID: `ob"warp`, Kind: state.OutboundKindWARP},
			},
			Routes: []state.Route{
				{ID: "r1", InboundID: "in1", MatchProfiles: []string{`prof"1\x`}, TargetOutbound: `ob"warp`},
			},
		},
	}

	dot := RenderDOT(net)
	if strings.Contains(dot, "198.51.100.10\ninjected") {
		t.Fatalf("raw newline leaked into DOT output:\n%s", dot)
	}
	if !strings.Contains(dot, `srv\"1`) {
		t.Fatalf("expected escaped server ID in DOT output:\n%s", dot)
	}
	if !strings.Contains(dot, `ob\"warp`) {
		t.Fatalf("expected escaped outbound ID in DOT output:\n%s", dot)
	}
	if !strings.Contains(dot, `prof\"1\\x`) {
		t.Fatalf("expected escaped route profile label in DOT output:\n%s", dot)
	}
}
