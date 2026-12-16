package compiler

import (
	"fmt"

	"github.com/albrys-klanky/u-vpnet/internal/state"
)

// Registry maps engine types to their EngineCompiler adapters.
type Registry struct {
	compilers map[string]EngineCompiler
}

func NewRegistry(adapters ...EngineCompiler) *Registry {
	r := &Registry{compilers: make(map[string]EngineCompiler, len(adapters))}
	for _, a := range adapters {
		r.compilers[a.Name()] = a
	}
	return r
}

func (r *Registry) ForNetwork(net *state.Network) (EngineCompiler, error) {
	if net == nil {
		return nil, fmt.Errorf("network is nil")
	}
	return r.ForEngine(net.Engine.Type)
}

func (r *Registry) ForEngine(engineType string) (EngineCompiler, error) {
	c, ok := r.compilers[engineType]
	if !ok {
		return nil, fmt.Errorf("no EngineCompiler registered for engine %q", engineType)
	}
	return c, nil
}
