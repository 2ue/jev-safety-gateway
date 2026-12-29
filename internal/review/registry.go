package review

import (
	"sort"
	"sync"
)

// Factory creates a provider instance.
type Factory func() Provider

var (
	registryMu sync.RWMutex
	registry   = map[string]Factory{}
	instances  = map[string]Provider{}
)

// Register adds a provider factory under name. Provider packages call this
// from init(); tests may register fakes under unique names. Re-registering a
// name drops the cached instance so the next lookup uses the new factory.
func Register(name string, f Factory) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[name] = f
	delete(instances, name)
}

// GetProvider returns the shared provider instance for name. Providers are
// stateless protocol adapters that own a pooled HTTP client, so reusing one
// instance keeps connections and transports from being recreated per call.
func GetProvider(name string) (Provider, bool) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if p, ok := instances[name]; ok {
		return p, true
	}
	f, ok := registry[name]
	if !ok {
		return nil, false
	}
	p := f()
	instances[name] = p
	return p, true
}

// ProviderNames returns the registered provider names in sorted order.
func ProviderNames() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registry))
	for name := range registry {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
