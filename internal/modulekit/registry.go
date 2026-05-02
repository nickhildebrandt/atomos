package modulekit

import (
	"fmt"
	"sort"
	"sync"
)

// registry is the package-private singleton that holds every registered
// module. Lookups happen through the public functions below.
var (
	regMu      sync.RWMutex
	registered = map[string]Module{}
)

// Register adds m to the registry. Panics on duplicate IDs because
// duplicate registration is a programming error (the binary is
// statically linked; same id twice means the wrong package was imported
// twice). Tests that need a clean registry should call ResetForTesting.
func Register(m Module) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, exists := registered[m.ID()]; exists {
		panic(fmt.Sprintf("modulekit: duplicate module id %q", m.ID()))
	}
	registered[m.ID()] = m
}

// Get returns the Module with the given id, or nil if not registered.
func Get(id string) Module {
	regMu.RLock()
	defer regMu.RUnlock()
	return registered[id]
}

// IDs returns every registered module id, sorted, primarily for
// `atomos --help` and "module not registered" error messages.
func IDs() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(registered))
	for id := range registered {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// RegisteredSet returns a map(id->true) suitable for config.Validate.
func RegisteredSet() map[string]bool {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make(map[string]bool, len(registered))
	for id := range registered {
		out[id] = true
	}
	return out
}

// ResetForTesting clears the registry. Production code never calls this.
func ResetForTesting() {
	regMu.Lock()
	defer regMu.Unlock()
	registered = map[string]Module{}
}
