package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"subconverter/internal/config"
	"subconverter/internal/profile"
)

func TestExpertTrustedProxyClientIPAndRateLimit(t *testing.T) {
	mkMgr := func(trusted string) *config.Manager {
		t.Setenv("SUBCONVERTER_TRUSTED_PROXIES", trusted)
		t.Setenv("SUBCONVERTER_ADMIN_PATH", "/admin-panel")
		t.Setenv("SUBCONVERTER_PROFILE_DIR", t.TempDir())
		mgr, _, err := config.Load(config.Overrides{EnvFile: filepath.Join(t.TempDir(), ".env")})
		if err != nil {
			t.Fatal(err)
		}
		return mgr
	}

	for _, tc := range []struct {
		name    string
		trusted string
		want429 bool
	}{
		{"untrusted peer forged XFF shares bucket", "", true},
		{"trusted proxy uses XFF buckets", "203.0.113.0/24", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := mkMgr(tc.trusted)
			cfg := mgr.Snapshot()
			store, err := profile.NewStore(t.TempDir(), func() config.Config { return cfg })
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			eh := &expertHandler{cfgMgr: mgr, store: store, limiter: profile.NewRateLimiter(mgr.Snapshot)}

			for i := 0; i < 3; i++ {
				w := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodPost, "/api/expert/spaces", bytes.NewBufferString(`{"label":"x"}`))
				r.RemoteAddr = "203.0.113.50:5000"
				r.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i)))
				eh.handleSpaces(w, r)
				if w.Code != http.StatusOK {
					t.Fatalf("request %d expected 200 got %d (%s)", i, w.Code, w.Body.String())
				}
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/expert/spaces", bytes.NewBufferString(`{"label":"x"}`))
			r.RemoteAddr = "203.0.113.50:5001"
			r.Header.Set("X-Forwarded-For", "9.9.9.9")
			eh.handleSpaces(w, r)
			if tc.want429 && w.Code != http.StatusTooManyRequests {
				t.Fatalf("forged XFF bypassed create_space rate limit, status=%d", w.Code)
			}
			if !tc.want429 && w.Code != http.StatusOK {
				t.Fatalf("distinct trusted XFF client should not be rate limited, status=%d (%s)", w.Code, w.Body.String())
			}
		})
	}
}

func TestExpertCreateSpaceMultiLineXFFRateLimit(t *testing.T) {
	t.Setenv("SUBCONVERTER_TRUSTED_PROXIES", "203.0.113.0/24")
	t.Setenv("SUBCONVERTER_ADMIN_PATH", "/admin-panel")
	t.Setenv("SUBCONVERTER_PROFILE_DIR", t.TempDir())
	mgr, _, err := config.Load(config.Overrides{EnvFile: filepath.Join(t.TempDir(), ".env")})
	if err != nil {
		t.Fatal(err)
	}
	cfg := mgr.Snapshot()
	store, err := profile.NewStore(t.TempDir(), func() config.Config { return cfg })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	eh := &expertHandler{cfgMgr: mgr, store: store, limiter: profile.NewRateLimiter(mgr.Snapshot)}

	send := func(forged, real string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/expert/spaces", bytes.NewBufferString(`{"label":"x"}`))
		r.RemoteAddr = "203.0.113.50:5000"
		r.Header.Add("X-Forwarded-For", forged)
		r.Header.Add("X-Forwarded-For", real)
		eh.handleSpaces(w, r)
		return w.Code
	}

	// create_space bucket limit is 3 per 10 minutes; vary forged first line each time.
	for i := 0; i < 3; i++ {
		if code := send("198.51.100."+string(rune('1'+i)), "198.51.100.250"); code != http.StatusOK {
			t.Fatalf("attempt %d expected 200, got %d", i+1, code)
		}
	}
	if code := send("192.0.2.99", "198.51.100.250"); code != http.StatusTooManyRequests {
		t.Fatalf("changing forged first XFF line must not bypass create_space limit, got status %d", code)
	}
	// Another real client behind the same proxy is not affected.
	if code := send("192.0.2.99", "198.51.100.251"); code != http.StatusOK {
		t.Fatalf("distinct real client should not share rate bucket, got status %d", code)
	}
}

func TestComputeURLsHashIncludesUpstreamUA(t *testing.T) {
	urls := []string{"https://example.com/a", "https://example.com/b"}
	h1 := computeURLsHash(urls, true, false, "clash.meta")
	h2 := computeURLsHash(urls, true, false, "surge-custom/1.0")
	h3 := computeURLsHash(urls, true, false, "clash.meta")
	if h1 == h2 {
		t.Fatal("different upstream User-Agents must produce different cache hashes")
	}
	if h1 != h3 {
		t.Fatal("same upstream User-Agent must produce stable cache hash")
	}
	if h1 == computeURLsHash(urls, false, false, "clash.meta") {
		t.Fatal("flags must still affect cache hash")
	}
}
