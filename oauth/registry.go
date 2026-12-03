package oauth

import (
	"fmt"
	"slices"
	"sync"

	"github.com/kaiizer777/go-auth/autherr"
)

// Registry manages thread-safe registration and dynamic lookup of OAuth providers.
type Registry interface {
	// Register associates a provider with the registry using its canonical ID.
	Register(provider Provider) error

	// Get retrieves a registered provider by slug, ignoring case and
	// surrounding whitespace.
	Get(providerID string) (Provider, error)

	// List returns a slice of all registered provider IDs.
	List() []string
}

type providerRegistry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

// NewRegistry initializes an empty thread-safe provider registry.
func NewRegistry() Registry {
	return &providerRegistry{
		providers: make(map[string]Provider),
	}
}

func (r *providerRegistry) Register(p Provider) error {
	if p == nil {
		return autherr.New(autherr.CodeInvalidConfig, "cannot register nil oauth provider", nil)
	}
	id := CanonicalProviderSlug(p.ID())
	if id == "" {
		return autherr.New(autherr.CodeInvalidConfig, "cannot register provider with empty id", nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.providers[id]; exists {
		return autherr.New(autherr.CodeInvalidConfig, fmt.Sprintf("oauth provider %q already registered", id), nil)
	}
	r.providers[id] = p
	return nil
}

func (r *providerRegistry) Get(providerID string) (Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[CanonicalProviderSlug(providerID)]
	if !ok {
		return nil, autherr.New(autherr.CodeOAuthProviderNotFound, "unsupported or unconfigured oauth provider: "+providerID, nil)
	}
	return p, nil
}

func (r *providerRegistry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	keys := make([]string, 0, len(r.providers))
	for k := range r.providers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
