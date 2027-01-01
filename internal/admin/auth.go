package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"subconverter/internal/clientip"
	"subconverter/internal/config"
)

const (
	SessionCookieName = "subconverter_admin_session"
	loginWindow       = 5 * time.Minute
	maxLoginFailures  = 10
	maxSessions       = 256
	maxRateIPs        = 4096
)

var (
	ErrRateLimited       = errors.New("too many failed login attempts")
	ErrInvalidCredential = errors.New("invalid username or password")
)

type sessionEntry struct {
	ExpiresAt time.Time
	Username  string
}
type Authenticator struct {
	cfgMgr   *config.Manager
	mu       sync.Mutex
	sessions map[string]sessionEntry
	rates    map[string][]time.Time
}

func NewAuthenticator(cfgMgr *config.Manager) *Authenticator {
	return &Authenticator{cfgMgr: cfgMgr, sessions: make(map[string]sessionEntry), rates: make(map[string][]time.Time)}
}
func isRequestHTTPS(r *http.Request) bool {
	return r != nil && (r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https"))
}
func clientIP(r *http.Request, cfgMgr *config.Manager) string {
	trusted := ""
	if cfgMgr != nil {
		trusted = cfgMgr.Snapshot().TrustedProxies
	}
	return clientip.NewResolver(trusted).ClientIPFromRequest(r)
}
func (a *Authenticator) cleanupLocked(now time.Time) {
	for tok, e := range a.sessions {
		if !now.Before(e.ExpiresAt) {
			delete(a.sessions, tok)
		}
	}
	cutoff := now.Add(-loginWindow)
	for ip, failures := range a.rates {
		failures = slices.DeleteFunc(failures, func(t time.Time) bool { return !t.After(cutoff) })
		if len(failures) == 0 {
			delete(a.rates, ip)
		} else {
			a.rates[ip] = failures
		}
	}
}
func (a *Authenticator) IsRateLimited(r *http.Request) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanupLocked(time.Now())
	return len(a.rates[clientIP(r, a.cfgMgr)]) >= maxLoginFailures
}
func (a *Authenticator) Login(w http.ResponseWriter, r *http.Request, username, password string) (time.Time, error) {
	ip, now := clientIP(r, a.cfgMgr), time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanupLocked(now)
	failures := a.rates[ip]
	if len(failures) >= maxLoginFailures {
		return time.Time{}, ErrRateLimited
	}
	cfg, expectedPass := a.cfgMgr.Snapshot(), a.cfgMgr.AdminPassword()
	if subtle.ConstantTimeCompare([]byte(username), []byte(cfg.AdminUser)) != 1 || subtle.ConstantTimeCompare([]byte(password), []byte(expectedPass)) != 1 || expectedPass == "" {
		if len(failures) == 0 && len(a.rates) >= maxRateIPs {
			evictOldest(a.rates, func(times []time.Time) time.Time { return times[len(times)-1] })
		}
		a.rates[ip] = append(failures, now)
		return time.Time{}, ErrInvalidCredential
	}
	delete(a.rates, ip)
	if len(a.sessions) >= maxSessions {
		evictOldest(a.sessions, func(e sessionEntry) time.Time { return e.ExpiresAt })
	}
	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		return time.Time{}, errors.New("failed to generate session token")
	}
	token := hex.EncodeToString(rawToken)
	ttl := cfg.AdminSessionTTL
	if ttl <= 0 {
		ttl = config.DefaultAdminSessionTTL
	}
	expires := now.Add(ttl)
	a.sessions[token] = sessionEntry{ExpiresAt: expires, Username: cfg.AdminUser}
	setSessionCookie(w, r, token, expires, int(ttl.Seconds()))
	return expires, nil
}
func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookieName, Value: token, Path: "/", Expires: expires.UTC(), MaxAge: maxAge,
		HttpOnly: true, Secure: isRequestHTTPS(r), SameSite: http.SameSiteStrictMode,
	})
}
func (a *Authenticator) Validate(r *http.Request) (string, time.Time, bool) {
	token := sessionToken(r)
	if token == "" {
		return "", time.Time{}, false
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.sessionLocked(token, now)
	return entry.Username, entry.ExpiresAt, ok
}
func sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}
func (a *Authenticator) sessionLocked(token string, now time.Time) (sessionEntry, bool) {
	entry, ok := a.sessions[token]
	if !ok || !now.Before(entry.ExpiresAt) {
		delete(a.sessions, token)
		return sessionEntry{}, false
	}
	return entry, true
}
func (a *Authenticator) ResetPassword(r *http.Request) (string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.sessionLocked(sessionToken(r), time.Now()); !ok {
		return "", http.StatusUnauthorized
	}
	newPass, err := a.cfgMgr.ResetAdminPassword()
	if err != nil {
		return "", http.StatusInternalServerError
	}
	a.sessions = make(map[string]sessionEntry)
	return newPass, http.StatusOK
}
func (a *Authenticator) Logout(w http.ResponseWriter, r *http.Request) {
	if token := sessionToken(r); token != "" {
		a.mu.Lock()
		delete(a.sessions, token)
		a.mu.Unlock()
	}
	setSessionCookie(w, r, "", time.Unix(0, 0), -1)
}
func evictOldest[V any](m map[string]V, ts func(V) time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for k, v := range m {
		if t := ts(v); oldestKey == "" || t.Before(oldestTime) {
			oldestKey, oldestTime = k, t
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}
