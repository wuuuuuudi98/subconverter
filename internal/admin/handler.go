package admin

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"subconverter/internal/config"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
)

type Handler struct {
	cfgMgr        *config.Manager
	logMgr        *logging.Manager
	metricsStore  *metrics.Store
	auth          *Authenticator
	adminHTML     []byte
	adminPagePath string
}

func NewHandler(cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store, adminHTML []byte) *Handler {
	return &Handler{
		cfgMgr:        cfgMgr,
		logMgr:        logMgr,
		metricsStore:  metricsStore,
		auth:          NewAuthenticator(cfgMgr),
		adminHTML:     adminHTML,
		adminPagePath: cfgMgr.Snapshot().AdminPath,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if path == h.adminPagePath || path == h.adminPagePath+"/" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(h.adminHTML)
		return
	}

	switch path {
	case "/api/admin/session":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		user, expires, ok := h.auth.Validate(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"user":          user,
			"expires_at":    expires.UTC().Format(time.RFC3339),
		})

	case "/api/admin/login":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !verifyAdminPostSecurity(w, r, true) {
			return
		}
		if h.auth.IsRateLimited(r) {
			writeError(w, http.StatusTooManyRequests, "too many failed login attempts, please try again later")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var creds struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || json.Unmarshal(body, &creds) != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if h.auth.IsRateLimited(r) {
			writeError(w, http.StatusTooManyRequests, "too many failed login attempts, please try again later")
			return
		}
		expires, ok := h.auth.Login(w, r, creds.Username, creds.Password)
		if !ok {
			if h.logMgr != nil {
				h.logMgr.Logger().Warn("admin login failed", "remote_ip", clientIP(r))
			}
			writeError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		user := cfgUser(h.cfgMgr)
		if h.logMgr != nil {
			h.logMgr.Logger().Info("admin login succeeded", "user", user)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"user":       user,
			"expires_at": expires.UTC().Format(time.RFC3339),
		})

	case "/api/admin/logout":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !verifyAdminPostSecurity(w, r, false) {
			return
		}
		h.auth.Logout(w, r)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case "/api/admin/overview":
		if !h.requireAuth(w, r, http.MethodGet) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config":  h.cfgMgr.Snapshot(),
			"metrics": h.metricsStore.Snapshot(),
		})

	case "/api/admin/config":
		if !h.requireAuth(w, r, http.MethodPost) {
			return
		}
		if !verifyAdminPostSecurity(w, r, true) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
		var patch config.RuntimePatch
		body, err := io.ReadAll(r.Body)
		if err != nil || json.Unmarshal(body, &patch) != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		updated, err := h.cfgMgr.UpdateRuntime(patch)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if h.logMgr != nil {
			h.logMgr.Logger().Info("admin runtime config updated",
				"log_level", updated.LogLevel,
				"allow_get_fetch", updated.AllowGetFetch,
				"max_body_mb", updated.MaxBodyMB,
				"fetch_timeout_sec", updated.FetchTimeoutSec,
			)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": updated})

	case "/api/admin/reload-env":
		if !h.requireAuth(w, r, http.MethodPost) {
			return
		}
		if !verifyAdminPostSecurity(w, r, false) {
			return
		}
		updated, err := h.cfgMgr.ReloadEnv()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if h.logMgr != nil {
			h.logMgr.Logger().Info("admin env reloaded", "env_file_loaded", updated.EnvFileLoaded, "log_level", updated.LogLevel)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": updated})

	case "/api/admin/logs":
		if !h.requireAuth(w, r, http.MethodGet) {
			return
		}
		limit := 100
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 {
				writeError(w, http.StatusBadRequest, "invalid limit parameter")
				return
			}
			if n > 500 {
				n = 500
			}
			limit = n
		}
		level := strings.TrimSpace(r.URL.Query().Get("level"))
		if strings.EqualFold(level, "all") {
			level = ""
		}
		if h.logMgr == nil {
			writeJSON(w, http.StatusOK, map[string]any{"lines": []string{}, "count": 0})
			return
		}
		lines, err := h.logMgr.ReadRecentLines(limit, level)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read log lines")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "count": len(lines)})

	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (h *Handler) requireAuth(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	if _, _, ok := h.auth.Validate(r); !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return false
	}
	return true
}

func cfgUser(m *config.Manager) string {
	return m.Snapshot().AdminUser
}

// verifyAdminPostSecurity enforces same-origin checks and JSON Content-Type to prevent
// cross-port / cross-subdomain CSRF attacks (e.g. HTML form enctype="text/plain").
func verifyAdminPostSecurity(w http.ResponseWriter, r *http.Request, requireJSON bool) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writeError(w, http.StatusForbidden, "cross-origin admin request blocked")
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			writeError(w, http.StatusForbidden, "cross-origin admin request blocked")
			return false
		}
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || !strings.EqualFold(mediaType, "application/json") {
			writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return false
		}
	} else if requireJSON {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	return true
}
