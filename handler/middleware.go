package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
	"github.com/kaiizer777/go-auth/db"
	"github.com/kaiizer777/go-auth/internal/nilcheck"
	"github.com/kaiizer777/go-auth/session"
)

type (
	ctxUserIDKey    struct{}
	ctxSessionIDKey struct{}
	ctxSessionKey   struct{}
	ctxRawIDKey     struct{}
)

var (
	contextKeyUserID    = ctxUserIDKey{}
	contextKeySessionID = ctxSessionIDKey{}
	contextKeySession   = ctxSessionKey{}
	contextKeyRawID     = ctxRawIDKey{}
)

// redactedToken encapsulates a raw session token to prevent accidental disclosure via context dumps/formatters.
type redactedToken string

func (r redactedToken) String() string {
	return "[REDACTED]"
}

func (r redactedToken) GoString() string {
	return "[REDACTED]"
}

// Internal helpers (consumed by handler/session.go)
func userIDFromContext(ctx context.Context) uuid.UUID {
	v, _ := ctx.Value(contextKeyUserID).(uuid.UUID)
	return v
}

func sessionIDFromContext(ctx context.Context) uuid.UUID {
	v, _ := ctx.Value(contextKeySessionID).(uuid.UUID)
	return v
}

func sessionFromContext(ctx context.Context) *session.Session {
	v, _ := ctx.Value(contextKeySession).(*session.Session)
	return v
}

func rawIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(contextKeyRawID).(redactedToken); ok {
		return string(v)
	}
	if v, ok := ctx.Value(contextKeyRawID).(string); ok {
		return v
	}
	return ""
}

// UserIDFromContext returns the authenticated user ID from ctx.
func UserIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	v, ok := ctx.Value(contextKeyUserID).(uuid.UUID)
	return v, ok && v != uuid.Nil
}

// SessionFromContext returns the authenticated session from ctx, or nil.
func SessionFromContext(ctx context.Context) *session.Session {
	return sessionFromContext(ctx)
}

// SessionIDFromContext returns the authenticated session ID from ctx.
func SessionIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	v, ok := ctx.Value(contextKeySessionID).(uuid.UUID)
	return v, ok && v != uuid.Nil
}

// RawSessionIDFromContext returns the raw session token from ctx.
func RawSessionIDFromContext(ctx context.Context) (string, bool) {
	if v, ok := ctx.Value(contextKeyRawID).(redactedToken); ok && v != "" {
		return string(v), true
	}
	if v, ok := ctx.Value(contextKeyRawID).(string); ok && v != "" {
		return v, true
	}
	return "", false
}

type recoveryResponseWriter struct {
	http.ResponseWriter
	committed bool
}

func (rw *recoveryResponseWriter) WriteHeader(statusCode int) {
	if statusCode < 100 || statusCode >= 200 || statusCode == http.StatusSwitchingProtocols {
		rw.committed = true
	}
	rw.ResponseWriter.WriteHeader(statusCode)
}

func (rw *recoveryResponseWriter) Write(b []byte) (int, error) {
	rw.committed = true
	return rw.ResponseWriter.Write(b)
}

func (rw *recoveryResponseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *recoveryResponseWriter) Flush() {
	flusher, ok := rw.ResponseWriter.(http.Flusher)
	if !ok {
		return
	}
	rw.committed = true
	flusher.Flush()
}

func isResponseCommitted(w http.ResponseWriter) bool {
	for w != nil {
		switch tw := w.(type) {
		case *recoveryResponseWriter:
			if tw.committed {
				return true
			}
			w = tw.ResponseWriter
		case *responseInterceptor:
			if tw.headerWritten {
				return true
			}
			w = tw.ResponseWriter
		case interface{ Committed() bool }:
			if tw.Committed() {
				return true
			}
			if u, ok := w.(interface{ Unwrap() http.ResponseWriter }); ok {
				w = u.Unwrap()
			} else {
				return false
			}
		case interface{ Unwrap() http.ResponseWriter }:
			w = tw.Unwrap()
		default:
			return false
		}
	}
	return false
}

// Recovery returns HTTP middleware that recovers from panics and emits an INTERNAL_ERROR response.
func Recovery(logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rw := &recoveryResponseWriter{ResponseWriter: w}
			defer func() {
				if rec := recover(); rec != nil {
					if err, ok := rec.(error); ok && errors.Is(err, http.ErrAbortHandler) {
						panic(rec)
					}
					logger.Error("panic recovered in http handler",
						"panic", fmt.Sprintf("%T", rec),
						"method", r.Method,
						"path", r.URL.Path,
					)
					if isResponseCommitted(rw) {
						panic(http.ErrAbortHandler)
					}
					autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "internal server error", nil))
				}
			}()
			next.ServeHTTP(rw, r)
		})
	}
}

// timeoutBody is the fixed 503 body for RequestTimeout. It is pre-marshalled
// because autherr.WriteJSON maps CodeInternalError to 500, not 503.
var timeoutBody = func() []byte {
	body, err := json.Marshal(autherr.Response{
		Code:    autherr.CodeInternalError,
		Message: "request timed out",
	})
	if err != nil {
		panic(fmt.Sprintf("marshal request timeout body: %v", err))
	}
	return body
}()

// normalizeRequestTimeout applies the handler-layer bound: non-positive
// values resolve to the default and over-maximum values clamp. A positive
// sub-minimum value passes untouched (stricter, never weaker); only the
// config layer rejects it.
func normalizeRequestTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return config.DefaultRequestTimeout
	}
	if d > config.MaxRequestTimeout {
		return config.MaxRequestTimeout
	}
	return d
}

// timeoutContentTypeWriter labels timeout-generated 503 responses as
// application/json. http.TimeoutHandler's timeout branch writes the
// JSON envelope with no Content-Type, so it would otherwise be
// sniffed as text/plain. The header is set at WriteHeader time only
// when absent: on the success path the stdlib has already copied any
// explicit inner Content-Type into the outer header map, and
// non-503 responses keep their sniffed type.
type timeoutContentTypeWriter struct {
	http.ResponseWriter
}

func (w *timeoutContentTypeWriter) WriteHeader(statusCode int) {
	if statusCode == http.StatusServiceUnavailable &&
		w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *timeoutContentTypeWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// RequestTimeout returns middleware that bounds handler execution via
// http.TimeoutHandler, responding 503 with the fixed timeout envelope on
// expiry.
func RequestTimeout(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		norm := normalizeRequestTimeout(d)
		timeout := http.TimeoutHandler(next, norm, string(timeoutBody))
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Bound blocked body reads by the same normalized
			// duration and let the server write the 503 without
			// draining the unread body first. Best-effort:
			// ErrNotSupported (recorders, deadline-less writers)
			// is ignored so the middleware keeps working
			// off-server; the server resets the read deadline
			// per request, so keep-alive reuse is unaffected.
			rc := http.NewResponseController(w)
			_ = rc.EnableFullDuplex()
			_ = rc.SetReadDeadline(time.Now().Add(norm))
			timeout.ServeHTTP(
				&timeoutContentTypeWriter{ResponseWriter: w}, r)
		})
	}
}

// SessionGetter resolves a session by raw token for authentication middleware.
type SessionGetter interface {
	GetSession(ctx context.Context, rawID string) (*session.Session, error)
}

// RequireAuth validates session credentials from cookies or Bearer headers.
func RequireAuth(sessionSvc SessionGetter, cfg *config.Config) func(http.Handler) http.Handler {
	if nilcheck.IsNil(sessionSvc) {
		sessionSvc = nil
	}
	if cfg == nil {
		defaultCfg := config.DefaultConfig()
		cfg = &defaultCfg
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if sessionSvc == nil {
				autherr.WriteHTTP(w, autherr.New(autherr.CodeInternalError, "session service unconfigured", nil))
				return
			}

			var rawID string
			var err error
			var isBearer bool

			if r.Header.Get("Authorization") != "" {
				// If Authorization header is present, strictly authenticate via Bearer token.
				// Never fall back to cookie authentication to prevent CSRF bypass via Bearer header spoofing.
				isBearer = true
				rawID, err = session.ReadBearerToken(r)
				if err != nil {
					autherr.WriteHTTP(w, err)
					return
				}
			} else {
				// No Authorization header: authenticate via session cookie.
				rawID, err = session.ReadSessionCookie(r, cfg)
				if err != nil {
					autherr.WriteHTTP(w, err)
					return
				}
			}

			// 3. Validate session lifetime & state
			sess, err := sessionSvc.GetSession(r.Context(), rawID)
			if err != nil {
				autherr.WriteHTTP(w, err)
				return
			}
			if sess == nil {
				autherr.WriteHTTP(w, autherr.ErrSessionNotFound)
				return
			}

			// Enforce transport binding: cookie sessions must be delivered via cookie;
			// bearer sessions must be delivered via Authorization: Bearer.
			if isBearer && sess.Type != db.SessionTypeBearer {
				autherr.WriteHTTP(w, autherr.ErrSessionInvalid)
				return
			}
			if !isBearer && sess.Type != db.SessionTypeCookie {
				autherr.WriteHTTP(w, autherr.ErrSessionInvalid)
				return
			}

			// 4. Inject authenticated session data into request context
			ctx := r.Context()
			ctx = context.WithValue(ctx, contextKeyUserID, sess.UserID)
			ctx = context.WithValue(ctx, contextKeySessionID, sess.ID)
			ctx = context.WithValue(ctx, contextKeySession, sess)
			ctx = context.WithValue(ctx, contextKeyRawID, redactedToken(rawID))

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
