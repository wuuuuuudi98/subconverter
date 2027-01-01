package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"subconverter/internal/config"
)

const (
	SessionCookieName = "subconverter_admin_session"
	loginWindow       = 5 * time.Minute
	maxLoginFailures  = 10
	maxSessions       = 256
	maxRateIPs        = 4096
)

type sessionEntry struct {
	ExpiresAt time.Time
	Username  string
}

type rateWindow struct {
	Failures []time.Time
}

type Authenticator struct {
	cfgMgr *config.Manager

	mu       sync.Mutex
	sessions map[string]sessionEntry
	rates    map[string]*rateWindow
}

func NewAuthenticator(cfgMgr *config.Manager) *Authenticator {
	return &Authenticator{
		cfgMgr:   cfgMgr,
		sessions: make(map[string]sessionEntry),
		rates:    make(map[string]*rateWindow),
	}
}

func isRequestHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

func (a *Authenticator) cleanupLocked(now time.Time) {
	for tok, entry := range a.sessions {
		if !now.Before(entry.ExpiresAt) {
			delete(a.sessions, tok)
		}
	}
	cutoff := now.Add(-loginWindow)
	for ip, rw := range a.rates {
		kept := rw.Failures[:0]
		for _, t := range rw.Failures {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(a.rates, ip)
		} else {
			rw.Failures = kept
		}
	}
}

func (a *Authenticator) IsRateLimited(r *http.Request) bool {
	ip := clientIP(r)
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanupLocked(now)
	rw, ok := a.rates[ip]
	return ok && len(rw.Failures) >= maxLoginFailures
}

func (a *Authenticator) Login(w http.ResponseWriter, r *http.Request, username, password string) (time.Time, bool) {
	ip := clientIP(r)
	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()

	cfg := a.cfgMgr.Snapshot()
	expectedUser := cfg.AdminUser
	expectedPass := a.cfgMgr.AdminPassword()
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(expectedUser)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(password), []byte(expectedPass)) == 1

	a.cleanupLocked(now)

	if rw, ok := a.rates[ip]; ok && len(rw.Failures) >= maxLoginFailures {
		return time.Time{}, false
	}

	if !userOK || !passOK || expectedPass == "" {
		rw, ok := a.rates[ip]
		if !ok {
			if len(a.rates) >= maxRateIPs {
				evictOldestRate(a.rates)
			}
			rw = &rateWindow{}
			a.rates[ip] = rw
		}
		rw.Failures = append(rw.Failures, now)
		return time.Time{}, false
	}
	delete(a.rates, ip)

	if len(a.sessions) >= maxSessions {
		evictOldestSession(a.sessions)
	}

	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		return time.Time{}, false
	}
	token := hex.EncodeToString(rawToken)
	ttl := cfg.AdminSessionTTL
	if ttl <= 0 {
		ttl = config.DefaultAdminSessionTTL
	}
	expires := now.Add(ttl)
	a.sessions[token] = sessionEntry{ExpiresAt: expires, Username: expectedUser}

	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires.UTC(),
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   isRequestHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
	return expires, true
}

func (a *Authenticator) Validate(r *http.Request) (string, time.Time, bool) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", time.Time{}, false
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.sessions[cookie.Value]
	if !ok || !now.Before(entry.ExpiresAt) {
		if ok {
			delete(a.sessions, cookie.Value)
		}
		return "", time.Time{}, false
	}
	return entry.Username, entry.ExpiresAt, true
}

// ResetPassword atomically re-validates the caller's session under a.mu, replaces the
// admin password, and invalidates all sessions. Returns new password or HTTP error status.
func (a *Authenticator) ResetPassword(r *http.Request) (string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()

	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", http.StatusUnauthorized
	}
	now := time.Now()
	if entry, ok := a.sessions[cookie.Value]; !ok || !now.Before(entry.ExpiresAt) {
		if ok {
			delete(a.sessions, cookie.Value)
		}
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
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
		a.mu.Lock()
		delete(a.sessions, cookie.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   isRequestHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func evictOldestSession(sessions map[string]sessionEntry) {
	var oldestKey string
	var oldestExp time.Time
	for k, v := range sessions {
		if oldestKey == "" || v.ExpiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = v.ExpiresAt
		}
	}
	if oldestKey != "" {
		delete(sessions, oldestKey)
	}
}

func evictOldestRate(rates map[string]*rateWindow) {
	var oldestIP string
	var oldestTime time.Time
	for ip, rw := range rates {
		if len(rw.Failures) == 0 {
			delete(rates, ip)
			return
		}
		last := rw.Failures[len(rw.Failures)-1]
		if oldestIP == "" || last.Before(oldestTime) {
			oldestIP = ip
			oldestTime = last
		}
	}
	if oldestIP != "" {
		delete(rates, oldestIP)
	}
}
