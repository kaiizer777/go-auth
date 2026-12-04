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

// ProviderRegistry is a thread-safe Registry implementation backed by an in-memory map.
type ProviderRegistry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

var _ Registry = (*ProviderRegistry)(nil)

// NewRegistry initializes an empty thread-safe provider registry.
func NewRegistry() *ProviderRegistry {
	return &ProviderRegistry{
		providers: make(map[string]Provider),
	}
}

// Register associates a provider with the registry using its canonical ID.
func (r *ProviderRegistry) Register(p Provider) error {
	if p == nil {
		return autherr.New(autherr.CodeInvalidConfig, "cannot register nil oauth provider", nil)
	}
	id := CanonicalProviderSlug(p.ID())
	if id == "" {
		return autherr.New(autherr.CodeInvalidConfig, "cannot register provider with empty id", nil)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.providers == nil {
		r.providers = make(map[string]Provider)
	}
	if _, exists := r.providers[id]; exists {
		return autherr.New(autherr.CodeInvalidConfig, fmt.Sprintf("oauth provider %q already registered", id), nil)
	}
	r.providers[id] = p
	return nil
}

// Get retrieves a registered provider by canonical slug.
func (r *ProviderRegistry) Get(providerID string) (Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[CanonicalProviderSlug(providerID)]
	if !ok {
		return nil, autherr.New(autherr.CodeOAuthProviderNotFound, "unsupported or unconfigured oauth provider: "+providerID, nil)
	}
	return p, nil
}

// List returns a sorted slice of all registered provider IDs.
func (r *ProviderRegistry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	keys := make([]string, 0, len(r.providers))
	for k := range r.providers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
