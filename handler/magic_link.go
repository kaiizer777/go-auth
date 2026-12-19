package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/magiclink"
	"github.com/kaiizer777/go-auth/ratelimit"
	"github.com/kaiizer777/go-auth/session"
)

// MagicLinkHandler handles HTTP requests for passwordless magic link authentication.
type MagicLinkHandler struct {
	svc          magiclink.Service
	cfg          *config.Config
	emailLimiter ratelimit.RateLimiter
	ipLimiter    ratelimit.RateLimiter
	ipResolver   *ratelimit.IPResolver
}

// MagicLinkHandlerOption configures optional dependencies for MagicLinkHandler.
type MagicLinkHandlerOption func(*MagicLinkHandler)

// WithMagicLinkHandlerConfig attaches the library configuration to MagicLinkHandler.
func WithMagicLinkHandlerConfig(cfg *config.Config) MagicLinkHandlerOption {
	return func(h *MagicLinkHandler) {
		h.cfg = cfg
	}
}

// WithMagicLinkHandlerRateLimiters attaches the rate limiters used by
// MagicLinkHandler. Only the fields this handler consumes are read; nil fields
// leave the matching tier unthrottled.
func WithMagicLinkHandlerRateLimiters(l ratelimit.RateLimiters) MagicLinkHandlerOption {
	return func(h *MagicLinkHandler) {
		h.emailLimiter = l.MagicLink
		h.ipLimiter = l.MagicLinkIP
	}
}

// WithMagicLinkHandlerIPResolver attaches a proxy-aware IPResolver to MagicLinkHandler.
func WithMagicLinkHandlerIPResolver(r *ratelimit.IPResolver) MagicLinkHandlerOption {
	return func(h *MagicLinkHandler) {
		h.ipResolver = r
	}
}

// NewMagicLinkHandler constructs a MagicLinkHandler.
func NewMagicLinkHandler(svc magiclink.Service, opts ...MagicLinkHandlerOption) *MagicLinkHandler {
	h := &MagicLinkHandler{svc: svc}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	if h.cfg == nil {
		cfg := config.DefaultConfig()
		h.cfg = &cfg
	}
	if nilcheck.IsNil(h.emailLimiter) {
		h.emailLimiter = nil
	}
	if nilcheck.IsNil(h.ipLimiter) {
		h.ipLimiter = nil
	}
	return h
}

type magicLinkInitiateRequest struct {
	Email string `json:"email"`
}

type magicLinkVerifyRequest struct {
	Token string `json:"token"`
}

// Initiate handles POST /auth/magic-link requests.
func (h *MagicLinkHandler) Initiate(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[magicLinkInitiateRequest](w, r)
	if !ok {
		return
	}
	emailAddr := strings.TrimSpace(strings.ToLower(req.Email))
	if emailAddr == "" {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInvalidEmail, "email is required", nil))
		return
	}

	ip := h.clientIP(r)
	if h.ipLimiter != nil && !h.ipLimiter.Allow("magiclink_initiate_ip:"+ip) {
		autherr.WriteJSON(w, autherr.New(autherr.CodeRateLimitExceeded, "rate limit exceeded", nil))
		return
	}
	if h.emailLimiter != nil && !h.emailLimiter.Allow("magiclink:"+emailAddr) {
		autherr.WriteJSON(w, autherr.New(autherr.CodeRateLimitExceeded, "rate limit exceeded", nil))
		return
	}

	if err := h.svc.Request(r.Context(), emailAddr, ip, r.UserAgent()); err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"message": "If an account exists for that email, a magic link has been sent.",
	})
}

// Verify handles POST /auth/magic-link/verify requests.
func (h *MagicLinkHandler) Verify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")

	req, ok := decodeJSON[magicLinkVerifyRequest](w, r)
	if !ok {
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		autherr.WriteJSON(w, autherr.New(autherr.CodeInvalidToken, "magic link token is required", nil))
		return
	}

	ip := h.clientIP(r)
	if h.ipLimiter != nil && !h.ipLimiter.Allow("magiclink_verify_ip:"+ip) {
		autherr.WriteJSON(w, autherr.New(autherr.CodeRateLimitExceeded, "rate limit exceeded", nil))
		return
	}
	res, err := h.svc.Verify(r.Context(), req.Token, db.SessionTypeCookie, ip, r.UserAgent())
	if err != nil {
		autherr.WriteJSON(w, err)
		return
	}

	if res.RequiresTOTP {
		ttlSeconds := 300
		if h.cfg.TOTP.ChallengeTokenTTL > 0 {
			ttlSeconds = int(h.cfg.TOTP.ChallengeTokenTTL / time.Second)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"two_factor_required": true,
			"challenge_token":     res.ChallengeToken,
			"expires_in":          ttlSeconds,
		})
		return
	}

	if res.RawSessionToken != "" {
		session.SetSessionCookie(w, res.RawSessionToken, h.cfg)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user":    res.User,
		"session": res.Session,
	})
}

func (h *MagicLinkHandler) clientIP(r *http.Request) string {
	if h.ipResolver != nil {
		return h.ipResolver.Resolve(r)
	}
	return ratelimit.ClientIP(r)
}
