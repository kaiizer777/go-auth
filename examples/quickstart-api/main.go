// Command quickstart-api is a minimal, single-file API using go-auth.
//
// The whole wiring is in this file on purpose: DB init, config, handler
// mount, and middleware, in the order the library expects them.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	goauth "github.com/kaiizer777/go-auth"
	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	gormstore "github.com/kaiizer777/go-auth/db/gorm"
	"github.com/kaiizer777/go-auth/handler"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	// --- 1. Configuration -------------------------------------------------
	// Start from the library's secure defaults and override only what this
	// deployment sets. DatabaseType stays at the library default:
	// config.DatabaseTypePostgres.
	cfg := config.DefaultConfig()
	cfg.DatabaseURL = envOr("DATABASE_URL", "")
	cfg.BaseURL = envOr("BASE_URL", "http://localhost:8080")
	cfg.AllowedOrigins = envList("ALLOWED_ORIGINS")

	// Secure by default. Local plain-HTTP development must explicitly opt out
	// with SESSION_COOKIE_SECURE=false or browsers/curl will not send the
	// session and CSRF cookies back over http://. Never do this in
	// production; serve HTTPS and leave it unset.
	cfg.Session.DisableSessionCookieSecure = !envBool("SESSION_COOKIE_SECURE", !cfg.Session.DisableSessionCookieSecure)

	// Secure by default: password login is blocked until the email address is
	// verified. Local quickstart can opt out with REQUIRE_EMAIL_VERIFICATION=false
	// (see .env.example) so the curl flow works without a mail server; leave it
	// unset and use the verification token logged by the hooks below.
	cfg.Password.DisableEmailVerification = !envBool("REQUIRE_EMAIL_VERIFICATION", !cfg.Password.DisableEmailVerification)

	// DEV ONLY: log email tokens instead of sending mail. Replace with a
	// real mailer (SMTP/API) before any real deployment. Remove these
	// hooks once real mail exists.
	cfg.EmailHooks.SendVerificationEmail = func(_ context.Context, recipient, token string) error {
		slog.Info("dev verification email", "to", recipient, "token", token,
			"verify_url", cfg.BaseURL+"/auth/verify/email#token="+token)
		return nil
	}
	cfg.EmailHooks.SendPasswordResetEmail = func(_ context.Context, recipient, token string) error {
		slog.Info("dev password reset email", "to", recipient, "token", token,
			"reset_url", cfg.BaseURL+"/auth/password/reset#token="+token)
		return nil
	}

	// Fail fast before opening any connection or running migrations.
	if err := cfg.Validate(); err != nil {
		return err
	}

	// --- 2. Database init ---------------------------------------------------
	// Connect runs the embedded Postgres migrations, then New builds the
	// store the library consumes. App.Close (deferred below) closes it.
	gormDB, err := gormstore.Connect(cfg)
	if err != nil {
		return err
	}
	store, err := gormstore.New(gormDB)
	if err != nil {
		return err
	}

	// --- 3. go-auth init ------------------------------------------------------
	app, err := goauth.NewWithStore(store, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	// --- 4. Router / handler mount --------------------------------------------
	// app.Handler() is the library's complete router: /auth/* and /health
	// only; CSRF, rate limiting, CORS, and security headers are
	// already wired inside it. Mount it as-is; do not wrap it in CSRF or
	// RequireAuth again. Only this example's own routes get explicit
	// middleware (section 5).
	mux := http.NewServeMux()
	mux.Handle("/", app.Handler())

	// --- 5. Middleware ----------------------------------------------------------
	// Order matters: CORS (outermost, so preflight OPTIONS short-circuits
	// before auth) -> CSRF -> RequireAuth (inner) -> handler, mirroring
	// the library's own chain for /auth/* routes.
	// app.CSRF/app.RequireAuth read the validated config from the Auth value.
	// CORS must wrap this route explicitly: app.Handler()'s CORS only
	// covers the library's own routes, not routes added here.
	protected := app.CSRF(app.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID, ok := handler.UserIDFromContext(r.Context())
		if !ok {
			autherr.WriteJSON(w, autherr.ErrUnauthenticated)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": "you are authenticated",
			"user_id": userID.String(),
		})
	})))
	mux.Handle("GET /protected", handler.CORS(cfg)(protected))
	// Preflight never reaches the GET pattern above; CORS short-circuits
	// it before CSRF/auth, exactly as inside app.Handler().
	mux.Handle("OPTIONS /protected", handler.CORS(cfg)(protected))

	// Recovery is outermost: it turns handler panics into a JSON 500
	// instead of a dropped connection.
	srv := &http.Server{
		Addr:              ":" + envOr("PORT", "8080"),
		Handler:           handler.Recovery(slog.Default())(mux),
		ReadHeaderTimeout: 10 * time.Second,
		// Bound the whole request read including the body, not just
		// headers, so a stalled body cannot hold a handler forever.
		ReadTimeout: 30 * time.Second,
		// WriteTimeout exceeds the maximum library request timeout (60s)
		// so a 503 timeout response can always be written.
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// --- 6. Serve until SIGINT/SIGTERM, then drain ----------------------------
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "":
		return fallback
	case "true", "1":
		return true
	case "false", "0":
		return false
	default:
		log.Fatalf("%s must be true or false, got %q", key, v)
		return fallback
	}
}

func envList(key string) []string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
