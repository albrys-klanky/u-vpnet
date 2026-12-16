package compiler

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
	"github.com/albrys-klanky/u-vpnet/internal/validator"
)

// EngineCompiler isolates proxy-engine JSON compilation behind a clean adapter interface,
// enabling future engines without changing core network state or CLI commands.
type EngineCompiler interface {
	Name() string
	CompileServer(net *state.Network, serverID string) ([]byte, error)
	ValidateCapabilities(net *state.Network, serverID string) []validator.Issue
}

var secretJSONKeys = map[string]bool{
	"private_key":           true,
	"header_protection_key": true,
	"pre_shared_key":        true,
	"preshared_key":         true,
	"token":                 true,
	"account_id":            true,
}

// RedactConfigJSON replaces secret JSON fields (private_key, header_protection_key,
// pre_shared_key, token, account_id) with "<redacted>" for safe display in stdout/diff.
func RedactConfigJSON(raw []byte) ([]byte, error) {
	var data any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("unmarshal JSON for redaction: %w", err)
	}
	redactWalk(data)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(data); err != nil {
		return nil, fmt.Errorf("marshal redacted JSON: %w", err)
	}
	return buf.Bytes(), nil
}

func redactWalk(v any) {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if secretJSONKeys[k] {
				if s, ok := val.(string); ok && s != "" {
					node[k] = crypto.RedactSecret(s)
				}
				continue
			}
			redactWalk(val)
		}
	case []any:
		for _, item := range node {
			redactWalk(item)
		}
	}
}
