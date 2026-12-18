package handler

import (
	"net/http"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/csrf"
)

// GetCSRFToken issues or refreshes the CSRF double-submit cookie for SPA clients.
// An already-valid cookie is reused (expiry refreshed) to avoid multi-tab overwrites.
func (h *Handler) GetCSRFToken(w http.ResponseWriter, r *http.Request) {
	// Token responses carry the cookie value; never let caches store them.
	w.Header().Set("Cache-Control", "no-store")
	cfg := &h.cfg
	// A CSRF cookie name colliding with the session cookie would expose
	// the session credential in the token response; refuse to proceed.
	csrfName, sessName := cfg.CSRF.CookieName, cfg.Session.CookieName
	if csrfName == "" || sessName == "" {
		dflt := config.DefaultConfig()
		if csrfName == "" {
			csrfName = dflt.CSRF.CookieName
		}
		if sessName == "" {
			sessName = dflt.Session.CookieName
		}
	}
	if csrfName == sessName {
		autherr.WriteHTTP(w, autherr.ErrCSRFCookieNameCollision)
		return
	}
	if c, err := r.Cookie(cfg.CSRF.CookieName); err == nil && csrf.ValidToken(c.Value) {
		csrf.SetCookie(w, c.Value, cfg)
		writeJSON(w, http.StatusOK, map[string]string{"csrf_token": c.Value})
		return
	}
	token, err := csrf.IssueCookie(w, cfg)
	if err != nil {
		autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "failed to generate CSRF token", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": token})
}
