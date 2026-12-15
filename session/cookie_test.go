package session

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kaiizer777/go-auth/autherr"
	"github.com/kaiizer777/go-auth/config"
)

func TestSetSessionCookie_Flags(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieName = "sid"
	cfg.SessionCookieSecure = true
	cfg.SessionCookieSameSite = http.SameSiteLaxMode
	cfg.SessionCookiePath = "/"
	cfg.SessionCookieDomain = "example.com"

	rec := httptest.NewRecorder()
	rawID := "0123456789abcdef0123456789abcdef"

	SetSessionCookie(rec, rawID, &cfg)

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}

	cookie := cookies[0]
	if cookie.Name != "sid" {
		t.Fatalf("expected cookie name 'sid', got %q", cookie.Name)
	}
	if cookie.Value != rawID {
		t.Fatalf("expected cookie value %q, got %q", rawID, cookie.Value)
	}
	if !cookie.HttpOnly {
		t.Fatal("expected HttpOnly to be true")
	}
	if !cookie.Secure {
		t.Fatal("expected Secure to be true")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected SameSite Lax, got %v", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Fatalf("expected Path '/', got %q", cookie.Path)
	}
	if cookie.Domain != "example.com" {
		t.Fatalf("expected Domain 'example.com', got %q", cookie.Domain)
	}
}

func TestSetSessionCookie_MaxAge(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionAbsoluteMaxAge = 12 * time.Hour

	rec := httptest.NewRecorder()
	SetSessionCookie(rec, "token", &cfg)

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}

	expectedMaxAge := int((12 * time.Hour) / time.Second)
	if cookies[0].MaxAge != expectedMaxAge {
		t.Fatalf("expected MaxAge %d, got %d", expectedMaxAge, cookies[0].MaxAge)
	}
}

func TestClearSessionCookie_MaxAge(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieName = "sid"

	rec := httptest.NewRecorder()
	ClearSessionCookie(rec, &cfg)

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}

	cookie := cookies[0]
	if cookie.Name != "sid" {
		t.Fatalf("expected cookie name 'sid', got %q", cookie.Name)
	}
	if cookie.Value != "" {
		t.Fatalf("expected empty cookie value, got %q", cookie.Value)
	}
	if cookie.MaxAge != -1 {
		t.Fatalf("expected MaxAge -1, got %d", cookie.MaxAge)
	}
	if !cookie.Expires.Equal(time.Unix(1, 0)) {
		t.Fatalf("expected Expires time.Unix(1, 0), got %v", cookie.Expires)
	}
	if !cookie.HttpOnly {
		t.Fatal("expected HttpOnly to be preserved as true")
	}
}

func TestSessionCookie_NilAndEmptyConfig(t *testing.T) {
	rawID := "0123456789abcdef0123456789abcdef"

	t.Run("nil cfg across all four functions", func(t *testing.T) {
		rec := httptest.NewRecorder()
		SetSessionCookie(rec, rawID, nil)
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		if cookies[0].Name != "sid" || cookies[0].Path != "/" {
			t.Fatalf("nil cfg cookie = %q path %q; want sid /", cookies[0].Name, cookies[0].Path)
		}
		if !cookies[0].HttpOnly {
			t.Fatal("expected HttpOnly true")
		}

		rec = httptest.NewRecorder()
		SetSessionCookieWithExpiry(rec, rawID, time.Now().Add(time.Hour), nil)
		cookies = rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != "sid" || cookies[0].Path != "/" {
			t.Fatalf("nil cfg expiry cookie = %v", cookies)
		}

		rec = httptest.NewRecorder()
		ClearSessionCookie(rec, nil)
		cookies = rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != "sid" || cookies[0].Path != "/" || cookies[0].MaxAge != -1 {
			t.Fatalf("nil cfg clear cookie = %v", cookies)
		}

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: "sid", Value: rawID})
		got, err := ReadSessionCookie(req, nil)
		if err != nil || got != rawID {
			t.Fatalf("ReadSessionCookie(nil) = %q, %v", got, err)
		}

		req = httptest.NewRequest(http.MethodGet, "/", nil)
		if _, err := ReadSessionCookie(req, nil); !errors.Is(err, autherr.ErrSessionNotFound) {
			t.Fatalf("absent cookie err = %v; want ErrSessionNotFound", err)
		}
	})

	t.Run("empty cfg defaults name and path without mutation", func(t *testing.T) {
		cfg := &config.Config{}
		rec := httptest.NewRecorder()
		SetSessionCookie(rec, rawID, cfg)
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != "sid" || cookies[0].Path != "/" {
			t.Fatalf("empty cfg cookie = %v", cookies)
		}
		if cfg.SessionCookieName != "" || cfg.SessionCookiePath != "" {
			t.Fatalf("caller cfg mutated: %+v", cfg)
		}
	})

	t.Run("narrow path falls back and clear matches set", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.SessionCookieName = "sid"
		cfg.SessionCookiePath = "/auth/oauth"

		rec := httptest.NewRecorder()
		SetSessionCookie(rec, rawID, &cfg)
		setCookies := rec.Result().Cookies()
		if len(setCookies) != 1 || setCookies[0].Path != "/" {
			t.Fatalf("narrow set cookie = %v", setCookies)
		}

		rec = httptest.NewRecorder()
		ClearSessionCookie(rec, &cfg)
		clearCookies := rec.Result().Cookies()
		if len(clearCookies) != 1 || clearCookies[0].Path != setCookies[0].Path {
			t.Fatalf("clear path mismatch: %v vs %v", clearCookies, setCookies)
		}
		if cfg.SessionCookiePath != "/auth/oauth" {
			t.Fatalf("caller cfg mutated to %q", cfg.SessionCookiePath)
		}
	})

	t.Run("covering /auth path preserved", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.SessionCookieName = "sid"
		cfg.SessionCookiePath = "/auth"
		rec := httptest.NewRecorder()
		SetSessionCookie(rec, rawID, &cfg)
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Path != "/auth" {
			t.Fatalf("cookie = %v", cookies)
		}
	})
}

func TestReadSessionCookie_Present(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieName = "sid"

	rawID := "0123456789abcdef0123456789abcdef"
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{
		Name:  "sid",
		Value: rawID,
	})

	extracted, err := ReadSessionCookie(req, &cfg)
	if err != nil {
		t.Fatalf("ReadSessionCookie failed: %v", err)
	}
	if extracted != rawID {
		t.Fatalf("expected %q, got %q", rawID, extracted)
	}
}

func TestReadSessionCookie_Absent(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieName = "sid"

	t.Run("cookie missing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		val, err := ReadSessionCookie(req, &cfg)
		if val != "" {
			t.Fatalf("expected empty value, got %q", val)
		}
		if !errors.Is(err, http.ErrNoCookie) {
			t.Fatalf("expected http.ErrNoCookie, got %v", err)
		}
		if !errors.Is(err, autherr.ErrSessionNotFound) {
			t.Fatalf("expected ErrSessionNotFound, got %v", err)
		}
	})

	t.Run("cookie empty value", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{
			Name:  "sid",
			Value: "",
		})
		val, err := ReadSessionCookie(req, &cfg)
		if val != "" {
			t.Fatalf("expected empty value, got %q", val)
		}
		if !errors.Is(err, http.ErrNoCookie) {
			t.Fatalf("expected http.ErrNoCookie, got %v", err)
		}
		if !errors.Is(err, autherr.ErrSessionNotFound) {
			t.Fatalf("expected ErrSessionNotFound, got %v", err)
		}
	})
}

func TestReadSessionCookie_UppercaseHex(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieName = "sid"

	upperID := "0123456789ABCDEF0123456789ABCDEF"
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{
		Name:  "sid",
		Value: upperID,
	})

	extracted, err := ReadSessionCookie(req, &cfg)
	if err != nil {
		t.Fatalf("ReadSessionCookie failed: %v", err)
	}
	expected := "0123456789abcdef0123456789abcdef"
	if extracted != expected {
		t.Fatalf("expected lowercase ID %q, got %q", expected, extracted)
	}
}

func TestReadSessionCookie_Invalid(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieName = "sid"

	tests := []struct {
		name  string
		value string
	}{
		{name: "short token", value: "0123456789abcdef0123456789abcde"},
		{name: "long token", value: "0123456789abcdef0123456789abcdef0"},
		{name: "non-hex token", value: "0123456789abcdef0123456789abcdeg"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{
				Name:  "sid",
				Value: tc.value,
			})
			val, err := ReadSessionCookie(req, &cfg)
			if val != "" {
				t.Fatalf("expected empty value, got %q", val)
			}
			if !errors.Is(err, autherr.ErrSessionInvalid) {
				t.Fatalf("expected ErrSessionInvalid, got %v", err)
			}
		})
	}
}

func TestSetSessionCookieWithExpiry(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SessionCookieName = "sid"
	cfg.SessionCookieSecure = true
	cfg.SessionCookieSameSite = http.SameSiteLaxMode
	cfg.SessionCookiePath = "/"
	cfg.SessionCookieDomain = "example.com"

	t.Run("computes dynamic MaxAge for future expiry", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rawID := "0123456789abcdef0123456789abcdef"
		expiresAt := time.Now().Add(3600 * time.Second)

		SetSessionCookieWithExpiry(rec, rawID, expiresAt, &cfg)

		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		c := cookies[0]
		if c.Name != "sid" || c.Value != rawID {
			t.Fatalf("unexpected cookie name/val: %s=%s", c.Name, c.Value)
		}
		if !c.HttpOnly || !c.Secure {
			t.Fatalf("expected HttpOnly and Secure true")
		}
		if c.MaxAge <= 3500 || c.MaxAge > 3600 {
			t.Fatalf("expected MaxAge ~3600s, got %d", c.MaxAge)
		}
	})

	t.Run("clamps non-positive remaining expiry to -1 for immediate deletion", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rawID := "0123456789abcdef0123456789abcdef"
		expiresAt := time.Now().Add(-10 * time.Second)

		SetSessionCookieWithExpiry(rec, rawID, expiresAt, &cfg)

		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		c := cookies[0]
		if c.MaxAge != -1 {
			t.Fatalf("expected MaxAge -1 for past expiry, got %d", c.MaxAge)
		}
	})
}
