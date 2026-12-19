package ratelimit

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
)

type windowEntry struct {
	mu         sync.Mutex
	timestamps []time.Time
}

// defaultMaxEntries bounds the maximum number of distinct keys tracked in memory.
const defaultMaxEntries = 100000

// RateLimiter defines the rate-limiting contract for endpoint and IP limiters.
type RateLimiter interface {
	Allow(key string) bool
	Reset(key string)
	RetryAfter(key string) time.Duration
}

// Limiter is a concurrency-safe sliding-window in-memory rate limiter with optimized RWMutex read paths.
type Limiter struct {
	mu         sync.RWMutex
	windows    map[string]*windowEntry
	duration   time.Duration
	max        int
	maxEntries int
	stopCh     chan struct{}
	stopOnce   sync.Once
}

// NewLimiter creates a Limiter with the given window duration and attempt cap.
// If duration <= 0, it defaults to 1 minute; if maxAttempts <= 0, it defaults to 1.
func NewLimiter(duration time.Duration, maxAttempts int) *Limiter {
	if duration <= 0 {
		duration = time.Minute
	}
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	return &Limiter{
		windows:    make(map[string]*windowEntry),
		duration:   duration,
		max:        maxAttempts,
		maxEntries: defaultMaxEntries,
		stopCh:     make(chan struct{}),
	}
}

// SetMaxEntries overrides the maximum allowed entries in the limiter window map.
// If maxEntries <= 0, defaultMaxEntries is used.
func (l *Limiter) SetMaxEntries(maxEntries int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	l.maxEntries = maxEntries
}

// Key builds the composite IP and account rate limit key.
func Key(ip, account string) string {
	return fmt.Sprintf("%s|%s", ip, account)
}

// IPKey returns a rate limit key scoped to the client IP address.
func IPKey(ip string) string {
	return "ip:" + ip
}

// AccountKey returns a rate limit key scoped to the account identifier (e.g. normalized email).
func AccountKey(account string) string {
	return "account:" + account
}

// TOTPIPKey returns a rate limit key scoped to the client IP address for TOTP endpoints.
func TOTPIPKey(ip string) string {
	return "totp:ip:" + ip
}

// TOTPUserKey returns a rate limit key scoped to the user ID for TOTP verification.
func TOTPUserKey(userID string) string {
	return "totp:user:" + userID
}

// ProfileUserKey returns a rate limit key scoped to the user ID for profile updates.
func ProfileUserKey(userID string) string {
	return "profile:user:" + userID
}

// DeleteUserKey returns a rate limit key scoped to the user ID for account deletion.
func DeleteUserKey(userID string) string {
	return "delete:user:" + userID
}

// ProxyHeader selects which proxy header IPResolver trusts.
type ProxyHeader string

// ProxyHeader values select which forwarding header IPResolver trusts.
const (
	ProxyHeaderAuto          ProxyHeader = ""
	ProxyHeaderXForwardedFor ProxyHeader = "X-Forwarded-For"
	ProxyHeaderForwarded     ProxyHeader = "Forwarded"
)

// IPResolver extracts the client IP address from an HTTP request, honoring
// Forwarded and X-Forwarded-For headers only when the immediate socket peer
// belongs to the configured trusted-proxy set.
type IPResolver struct {
	trusted []netip.Prefix
	header  ProxyHeader
}

var defaultIPResolver = &IPResolver{}

// NewIPResolver constructs an IPResolver from a list of trusted proxy IPs or
// CIDRs. An empty list trusts no proxies and always returns the socket peer.
func NewIPResolver(trustedProxies []string) (*IPResolver, error) {
	return NewIPResolverWithHeader(trustedProxies, ProxyHeaderAuto)
}

// NewIPResolverWithHeader constructs an IPResolver that honors the configured
// forwarding header when the socket peer is in trustedProxies.
// ProxyHeaderAuto checks X-Forwarded-For then Forwarded; ProxyHeaderXForwardedFor
// and ProxyHeaderForwarded honor only that header.
func NewIPResolverWithHeader(trustedProxies []string, header ProxyHeader) (*IPResolver, error) {
	switch header {
	case ProxyHeaderAuto, ProxyHeaderXForwardedFor, ProxyHeaderForwarded:
	default:
		return nil, fmt.Errorf("ratelimit: invalid proxy header %q", header)
	}
	if len(trustedProxies) == 0 {
		return &IPResolver{header: header}, nil
	}
	prefixes := make([]netip.Prefix, 0, len(trustedProxies))
	for _, entry := range trustedProxies {
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("ratelimit: invalid trusted proxy %q: %w", entry, err)
			}
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					return nil, fmt.Errorf("ratelimit: invalid IPv4-mapped trusted proxy %q: prefix length %d < 96", entry, p.Bits())
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			// Mirror config.Config validation: reject any entry whose
			// normalized form matches every address, so a mapped
			// catch-all cannot slip past this constructor.
			if p.Bits() == 0 {
				return nil, fmt.Errorf("ratelimit: overly broad trusted proxy %q matches every address", entry)
			}
			prefixes = append(prefixes, p)
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("ratelimit: invalid trusted proxy %q: %w", entry, err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return &IPResolver{trusted: prefixes, header: header}, nil
}

// Resolve returns the normalized client IP for r, or "" if r is nil.
func (ipr *IPResolver) Resolve(r *http.Request) string {
	if r == nil {
		return ""
	}
	peer, ok := parseHostPortIP(r.RemoteAddr)
	if !ok {
		return stripHostPort(r.RemoteAddr)
	}
	if ipr == nil || !ipr.isTrusted(peer) {
		return peer.String()
	}

	if ipr.header != ProxyHeaderForwarded {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			if hops, valid := parseXFFHops(xff); valid && len(hops) > 0 {
				return ipr.leftmostUntrusted(hops, peer).String()
			}
			return peer.String()
		}
	}

	if ipr.header != ProxyHeaderXForwardedFor {
		if fwd := r.Header.Values("Forwarded"); len(fwd) > 0 {
			if hops, valid := parseForwardedHops(fwd); valid && len(hops) > 0 {
				return ipr.leftmostUntrusted(hops, peer).String()
			}
			return peer.String()
		}
	}

	return peer.String()
}

func (ipr *IPResolver) isTrusted(addr netip.Addr) bool {
	for _, p := range ipr.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (ipr *IPResolver) leftmostUntrusted(hops []netip.Addr, peer netip.Addr) netip.Addr {
	for i := len(hops) - 1; i >= 0; i-- {
		if !ipr.isTrusted(hops[i]) {
			return hops[i]
		}
	}
	return peer
}

func parseForwardedHops(values []string) ([]netip.Addr, bool) {
	var hops []netip.Addr
	for _, v := range values {
		for _, elem := range strings.Split(v, ",") {
			var foundFor bool
			for _, param := range strings.Split(elem, ";") {
				param = strings.TrimSpace(param)
				if len(param) < 4 || !strings.EqualFold(param[:4], "for=") {
					continue
				}
				val := strings.TrimSpace(param[4:])
				val = strings.Trim(val, `"`)
				addr, ok := parseHostPortIP(val)
				if !ok {
					return nil, false
				}
				hops = append(hops, addr)
				foundFor = true
				break
			}
			if !foundFor {
				return nil, false
			}
		}
	}
	return hops, true
}

func parseXFFHops(values []string) ([]netip.Addr, bool) {
	var hops []netip.Addr
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			addr, ok := parseHostPortIP(part)
			if !ok {
				return nil, false
			}
			hops = append(hops, addr)
		}
	}
	return hops, true
}

func parseHostPortIP(raw string) (netip.Addr, bool) {
	s := stripHostPort(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func stripHostPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return strings.Trim(s, "[]")
}

// ClientIP extracts the client IP address from r.RemoteAddr, stripping the port
// and normalizing IPv6 bracket enclosing formats.
func ClientIP(r *http.Request) string {
	return defaultIPResolver.Resolve(r)
}

// Allow evaluates whether an action is permitted within the sliding window.
// Only successful attempts are recorded — blocked calls do not increment counter.
// Uses an RWMutex read path on existing keys to minimize lock contention.
// When the key map is at maxEntries capacity, Allow probes a bounded number of
// entries to reclaim an expired slot and fails closed (returns false) for new
// keys if no slot is available.
func (l *Limiter) Allow(key string) bool {
	l.mu.RLock()
	entry, ok := l.windows[key]
	if ok {
		entry.mu.Lock()
		l.mu.RUnlock()
	} else {
		l.mu.RUnlock()
		l.mu.Lock()
		entry, ok = l.windows[key]
		if !ok {
			limit := l.maxEntries
			if limit <= 0 {
				limit = defaultMaxEntries
			}
			if len(l.windows) >= limit {
				l.evictOneExpired(time.Now().Add(-l.duration))
				if len(l.windows) >= limit {
					l.mu.Unlock()
					return false
				}
			}
			if !ok {
				entry = &windowEntry{}
				l.windows[key] = entry
			}
		}
		entry.mu.Lock()
		l.mu.Unlock()
	}

	defer entry.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.duration)

	valid := entry.timestamps[:0]
	for _, t := range entry.timestamps {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	entry.timestamps = valid

	if len(entry.timestamps) >= l.max {
		return false
	}

	entry.timestamps = append(entry.timestamps, now)
	return true
}

// evictOneExpired probes a bounded number of map entries under l.mu.Lock()
// and deletes the first expired entry found, keeping at-capacity rejection O(1).
func (l *Limiter) evictOneExpired(cutoff time.Time) {
	const maxProbes = 8
	probes := 0
	for k, e := range l.windows {
		if probes >= maxProbes {
			break
		}
		probes++
		e.mu.Lock()
		expired := true
		for _, t := range e.timestamps {
			if t.After(cutoff) {
				expired = false
				break
			}
		}
		e.mu.Unlock()
		if expired {
			delete(l.windows, k)
			return
		}
	}
}

// Reset clears the counter for key on successful authentication.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	if entry, ok := l.windows[key]; ok {
		entry.mu.Lock()
		delete(l.windows, key)
		entry.timestamps = nil
		entry.mu.Unlock()
	}
	l.mu.Unlock()
}

// StartCleanup runs a background eviction loop to prevent memory bloat.
// It stops when either done receives/closes, or Close() is called.
func (l *Limiter) StartCleanup(tick time.Duration, done <-chan struct{}) {
	if tick <= 0 {
		tick = 5 * time.Minute
	}
	go func() {
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				l.prune()
			case <-done:
				return
			case <-l.stopCh:
				return
			}
		}
	}()
}

// Close gracefully stops any background cleanup goroutines.
func (l *Limiter) Close() {
	l.stopOnce.Do(func() {
		close(l.stopCh)
	})
}

// Prune removes fully-expired window entries from the map.
func (l *Limiter) Prune() {
	l.prune()
}

func (l *Limiter) prune() {
	const batchSize = 256
	cutoff := time.Now().Add(-l.duration)

	type candidate struct {
		key   string
		entry *windowEntry
	}

	l.mu.RLock()
	if len(l.windows) == 0 {
		l.mu.RUnlock()
		return
	}

	candidates := make([]candidate, 0, len(l.windows))
	for k, entry := range l.windows {
		candidates = append(candidates, candidate{key: k, entry: entry})
	}
	l.mu.RUnlock()

	for i := 0; i < len(candidates); i += batchSize {
		end := i + batchSize
		if end > len(candidates) {
			end = len(candidates)
		}
		batch := candidates[i:end]

		expiredKeys := make([]string, 0, len(batch))
		for _, c := range batch {
			c.entry.mu.Lock()
			allExpired := true
			for _, t := range c.entry.timestamps {
				if t.After(cutoff) {
					allExpired = false
					break
				}
			}
			if allExpired {
				c.entry.timestamps = nil
				expiredKeys = append(expiredKeys, c.key)
			}
			c.entry.mu.Unlock()
		}

		if len(expiredKeys) > 0 {
			l.mu.Lock()
			for _, k := range expiredKeys {
				if entry, ok := l.windows[k]; ok {
					entry.mu.Lock()
					if len(entry.timestamps) == 0 && l.windows[k] == entry {
						delete(l.windows, k)
					}
					entry.mu.Unlock()
				}
			}
			l.mu.Unlock()
		}
	}
}

// RetryAfter returns the duration until the rate limit will permit a new attempt.
// If the key has not reached the attempt limit, 0 is returned.
func (l *Limiter) RetryAfter(key string) time.Duration {
	l.mu.RLock()
	entry, ok := l.windows[key]
	if !ok {
		l.mu.RUnlock()
		return 0
	}
	entry.mu.Lock()
	l.mu.RUnlock()

	defer entry.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.duration)
	validCount := 0
	var oldestValid time.Time
	for _, t := range entry.timestamps {
		if t.After(cutoff) {
			if oldestValid.IsZero() {
				oldestValid = t
			}
			validCount++
		}
	}

	if validCount < l.max {
		return 0
	}

	rem := oldestValid.Add(l.duration).Sub(now)
	if rem > 0 {
		return rem
	}
	return 0
}

// WriteRateLimitError writes a 429 response using autherr.WriteJSON and sets the Retry-After header.
func WriteRateLimitError(w http.ResponseWriter, retryAfter time.Duration) {
	if retryAfter > 0 {
		seconds := int(math.Ceil(retryAfter.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
	}
	autherr.WriteJSON(w, autherr.ErrRateLimitExceeded)
}
