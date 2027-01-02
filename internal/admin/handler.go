package admin

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"subconverter/internal/clientip"
	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/profile"
)

type Handler struct {
	cfgMgr        *config.Manager
	logMgr        *logging.Manager
	metricsStore  *metrics.Store
	profileStore  *profile.Store
	auth          *Authenticator
	adminHTML     []byte
	adminHTMLGzip []byte
}

func NewHandler(cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store, adminHTML []byte) *Handler {
	return &Handler{
		cfgMgr:        cfgMgr,
		logMgr:        logMgr,
		metricsStore:  metricsStore,
		auth:          NewAuthenticator(cfgMgr),
		adminHTML:     adminHTML,
		adminHTMLGzip: precompressAdminGzip(adminHTML),
	}
}

func precompressAdminGzip(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil
	}
	if _, err := zw.Write(raw); err != nil {
		return nil
	}
	if err := zw.Close(); err != nil {
		return nil
	}
	return buf.Bytes()
}

func adminAcceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc := strings.TrimSpace(part)
		if enc == "" {
			continue
		}
		name, params, _ := strings.Cut(enc, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		if params == "" {
			return true
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = parsed
				}
			}
		}
		return q > 0
	}
	return false
}

func (h *Handler) SetProfileStore(ps *profile.Store) {
	h.profileStore = ps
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
func (h *Handler) log(level slog.Level, msg string, attrs ...any) {
	if h.logMgr != nil {
		h.logMgr.Logger().Log(context.Background(), level, msg, attrs...)
	}
}

type adminRoute struct {
	method   string
	needAuth bool
	jsonBody bool
	fn       func(h *Handler, w http.ResponseWriter, r *http.Request)
}

var adminRoutes = map[string]adminRoute{
	"/api/admin/session":          {method: http.MethodGet, fn: routeSession},
	"/api/admin/login":            {method: http.MethodPost, jsonBody: true, fn: routeLogin},
	"/api/admin/path":             {method: http.MethodPost, needAuth: true, jsonBody: true, fn: routePath},
	"/api/admin/password-reset":   {method: http.MethodPost, needAuth: true, fn: routePasswordReset},
	"/api/admin/logout":           {method: http.MethodPost, fn: routeLogout},
	"/api/admin/overview":         {method: http.MethodGet, needAuth: true, fn: routeOverview},
	"/api/admin/config":           {method: http.MethodPost, needAuth: true, jsonBody: true, fn: routeConfig},
	"/api/admin/reload-env":       {method: http.MethodPost, needAuth: true, fn: routeReloadEnv},
	"/api/admin/logs":             {method: http.MethodGet, needAuth: true, fn: routeLogs},
	"/api/admin/templates":        {method: http.MethodGet, needAuth: true, fn: routeTemplatesList},
	"/api/admin/templates/reload": {method: http.MethodPost, needAuth: true, fn: routeTemplatesReload},
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p := h.cfgMgr.Snapshot().AdminPath; r.URL.Path == p || r.URL.Path == p+"/" {
		h.serveAdminPage(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/admin/templates/") && r.URL.Path != "/api/admin/templates/reload" {
		h.routeTemplateItem(w, r)
		return
	}
	if r.URL.Path == "/api/admin/config" && r.Method == http.MethodPut {
		if _, _, ok := h.auth.Validate(r); !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if !h.verifyAdminPostSecurity(w, r, true) {
			return
		}
		routeConfig(h, w, r)
		return
	}
	if r.URL.Path == "/api/admin/expert/spaces" {
		h.routeExpertSpaces(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/admin/expert/spaces/") {
		h.routeExpertSpaceItem(w, r)
		return
	}
	if r.URL.Path == "/api/admin/expert/cleanup" {
		h.routeExpertCleanup(w, r)
		return
	}
	rt, ok := adminRoutes[r.URL.Path]
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != rt.method {
		w.Header().Set("Allow", rt.method)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if rt.needAuth {
		if _, _, ok := h.auth.Validate(r); !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
	}
	if rt.method == http.MethodPost && !h.verifyAdminPostSecurity(w, r, rt.jsonBody) {
		return
	}
	rt.fn(h, w, r)
}
func (h *Handler) serveAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Add("Vary", "Accept-Encoding")
	body := h.adminHTML
	if len(h.adminHTMLGzip) > 0 && len(h.adminHTMLGzip) < len(h.adminHTML) && adminAcceptsGzip(r) {
		header.Set("Content-Encoding", "gzip")
		body = h.adminHTMLGzip
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
func readJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	if body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes)); err != nil || json.Unmarshal(body, dst) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}
func routeSession(h *Handler, w http.ResponseWriter, r *http.Request) {
	user, expires, ok := h.auth.Validate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user": user, "expires_at": expires.UTC().Format(time.RFC3339)})
}
func routeLogin(h *Handler, w http.ResponseWriter, r *http.Request) {
	const rateLimitMessage = "too many failed login attempts, please try again later"
	if h.auth.IsRateLimited(r) {
		writeError(w, http.StatusTooManyRequests, rateLimitMessage)
		return
	}
	var creds struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSONBody(w, r, 64*1024, &creds) {
		return
	}
	expires, err := h.auth.Login(w, r, creds.Username, creds.Password)
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, rateLimitMessage)
			return
		}
		h.log(slog.LevelWarn, "admin login failed", "remote_ip", clientIP(r, h.cfgMgr))
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	user := h.cfgMgr.Snapshot().AdminUser
	h.log(slog.LevelInfo, "admin login succeeded", "user", user)
	resp := map[string]any{"ok": true, "user": user, "expires_at": expires.UTC().Format(time.RFC3339)}
	p, firstNotice := h.cfgMgr.ClaimAdminPathNotice()
	if firstNotice || h.cfgMgr.AdminPathPersistFailed() {
		if _, err := h.cfgMgr.PersistAdminPath(); err != nil {
			h.log(slog.LevelWarn, "persist admin path to env failed; keeping in-memory path for this process", "error", err.Error())
			resp["admin_path_persist_error"] = "admin path could not be persisted to .env; it will revert on restart until persisted (update it in admin settings or fix .env permissions)"
		} else {
			h.log(slog.LevelInfo, "admin path persisted to env")
		}
	}
	if firstNotice {
		resp["admin_path_once"] = p
	}
	writeJSON(w, http.StatusOK, resp)
}
func routePath(h *Handler, w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if !readJSONBody(w, r, 64*1024, &req) {
		return
	}
	updated, persisted, err := h.cfgMgr.UpdateAdminPath(req.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.log(slog.LevelInfo, "admin path updated", "env_persisted", persisted)
	out := map[string]any{"ok": true, "admin_path": updated.AdminPath, "persisted": persisted, "config": updated}
	if !persisted {
		h.log(slog.LevelWarn, "admin path applied in memory but writing .env failed", "env_file", updated.EnvFile)
		out["warning"] = "admin path applied in memory, but writing .env failed (read-only or unwritable); it will revert on restart"
	}
	writeJSON(w, http.StatusOK, out)
}
func routePasswordReset(h *Handler, w http.ResponseWriter, r *http.Request) {
	newPass, status := h.auth.ResetPassword(r)
	if status != http.StatusOK {
		writeError(w, status, "session expired or failed to reset password")
		return
	}
	h.log(slog.LevelInfo, "admin password reset via UI")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "password": newPass})
}
func routeLogout(h *Handler, w http.ResponseWriter, r *http.Request) {
	h.auth.Logout(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
func routeOverview(h *Handler, w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"config": h.cfgMgr.Snapshot(), "metrics": h.metricsStore.Snapshot()})
}
func routeConfig(h *Handler, w http.ResponseWriter, r *http.Request) {
	var patch config.RuntimePatch
	if !readJSONBody(w, r, 256*1024, &patch) {
		return
	}
	updated, err := h.cfgMgr.UpdateRuntime(patch)
	h.writeConfigUpdate(w, updated, err, "admin runtime config updated", "log_level", updated.LogLevel,
		"allow_get_fetch", updated.AllowGetFetch, "max_body_mb", updated.MaxBodyMB, "fetch_timeout_sec", updated.FetchTimeoutSec)
}
func routeReloadEnv(h *Handler, w http.ResponseWriter, r *http.Request) {
	var plan *emit.TemplateReloadPlan
	updated, err := h.cfgMgr.ReloadEnvWithHooks(
		func(candidate config.Config) error {
			var perr error
			plan, perr = emit.PrepareReloadTemplates(candidate.DefaultTemplate)
			if perr != nil {
				h.log(slog.LevelWarn, "prepare template reload during reload-env failed", "error", perr.Error())
			}
			return perr
		},
		func() error {
			if plan != nil {
				return plan.Commit()
			}
			return nil
		},
	)
	h.writeConfigUpdate(w, updated, err, "admin env reloaded", "env_file_loaded", updated.EnvFileLoaded, "log_level", updated.LogLevel)
}

func routeTemplatesList(h *Handler, w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	writeJSON(w, http.StatusOK, map[string]any{
		"default_template": emit.DefaultTemplateName(),
		"template_dir":     emit.TemplateDir(),
		"targets":          emit.TemplateTargets(),
		"templates":        emit.ListTemplates(target),
	})
}

func routeTemplatesReload(h *Handler, w http.ResponseWriter, r *http.Request) {
	var req struct {
		DefaultTemplate string `json:"default_template"`
	}
	if r.Body != nil {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
		}
	}
	reqDef := strings.TrimSpace(req.DefaultTemplate)
	if err := emit.ReloadTemplatesWithDefault(reqDef); err != nil {
		status := http.StatusInternalServerError
		if reqDef != "" && (strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "invalid template name")) {
			status = http.StatusBadRequest
		}
		writeError(w, status, err.Error())
		return
	}
	if reqDef != "" {
		want := strings.ToLower(reqDef)
		if want == "default" {
			want = emit.DefaultTemplate
		}
		if emit.DefaultTemplateName() != want {
			writeError(w, http.StatusInternalServerError, "template reload did not apply requested default template")
			return
		}
	}
	h.cfgMgr.UpdateDefaultTemplate(emit.DefaultTemplateName())
	all := emit.ListTemplates("")
	h.log(slog.LevelInfo, "admin templates reloaded", "default_template", emit.DefaultTemplateName(), "count", len(all))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"status":           "ok",
		"default_template": emit.DefaultTemplateName(),
		"count":            len(all),
	})
}

func (h *Handler) routeTemplateItem(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.auth.Validate(r); !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/admin/templates/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	target, name := parts[0], parts[1]
	switch r.Method {
	case http.MethodGet:
		detail, ok := emit.GetTemplate(target, name)
		if !ok {
			writeError(w, http.StatusNotFound, "template not found")
			return
		}
		writeJSON(w, http.StatusOK, detail)
	case http.MethodPut:
		if !h.verifyAdminPostSecurity(w, r, true) {
			return
		}
		var req struct {
			Content string `json:"content"`
		}
		if !readJSONBody(w, r, (2<<20)+16*1024, &req) {
			return
		}
		if err := emit.SaveTemplate(target, name, req.Content); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		detail, _ := emit.GetTemplate(target, name)
		h.log(slog.LevelInfo, "admin template saved", "target", target, "name", name)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "ok", "template": detail.TemplateInfo})
	case http.MethodDelete:
		if !h.verifyAdminPostSecurity(w, r, false) {
			return
		}
		restored, err := emit.DeleteTemplate(target, name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.cfgMgr.UpdateDefaultTemplate(emit.DefaultTemplateName())
		h.log(slog.LevelInfo, "admin template deleted", "target", target, "name", name, "restored_builtin", restored)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "ok", "restored_builtin": restored, "default_template": emit.DefaultTemplateName()})
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) routeExpertSpaces(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.auth.Validate(r); !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if h.profileStore == nil {
		writeError(w, http.StatusServiceUnavailable, "expert profile store is not initialized")
		return
	}
	switch r.Method {
	case http.MethodGet:
		spaces := h.profileStore.ListAdminSpaces()
		if spaces == nil {
			spaces = []profile.AdminSpaceSummary{}
		}
		totalProfiles := 0
		for _, sp := range spaces {
			totalProfiles += sp.ProfileCount
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"spaces":         spaces,
			"total_spaces":   len(spaces),
			"total_profiles": totalProfiles,
		})
	case http.MethodPost:
		if !h.verifyAdminPostSecurity(w, r, true) {
			return
		}
		var req struct {
			Label       string `json:"label"`
			MaxProfiles int    `json:"max_profiles"`
		}
		if !readJSONBody(w, r, 16*1024, &req) {
			return
		}
		sp, plainKey, err := h.profileStore.CreateSpace(req.Label, true, req.MaxProfiles)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, profile.ErrDisabled) {
				status = http.StatusForbidden
			} else if errors.Is(err, profile.ErrQuotaExceeded) {
				status = http.StatusTooManyRequests
			}
			writeError(w, status, err.Error())
			return
		}
		h.log(slog.LevelInfo, "admin issued expert space key", "owner_id_prefix", sp.OwnerID[:min(8, len(sp.OwnerID))], "label", logging.SanitizeLogValue(sp.Label, 64))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"space_key": plainKey,
			"space":     sp,
		})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) routeExpertSpaceItem(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.auth.Validate(r); !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if h.profileStore == nil {
		writeError(w, http.StatusServiceUnavailable, "expert profile store is not initialized")
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.verifyAdminPostSecurity(w, r, false) {
		return
	}
	ownerID := strings.TrimPrefix(r.URL.Path, "/api/admin/expert/spaces/")
	if ownerID == "" || strings.Contains(ownerID, "/") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if err := h.profileStore.RevokeSpace(ownerID); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, profile.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	h.log(slog.LevelInfo, "admin revoked expert space", "owner_id_prefix", ownerID[:min(8, len(ownerID))])
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) routeExpertCleanup(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := h.auth.Validate(r); !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if h.profileStore == nil {
		writeError(w, http.StatusServiceUnavailable, "expert profile store is not initialized")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.verifyAdminPostSecurity(w, r, false) {
		return
	}
	force := true
	if r.Body != nil {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			var req struct {
				Force *bool `json:"force"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			if req.Force != nil {
				force = *req.Force
			}
		}
	}
	removedSpaces, removedProfiles, err := h.profileStore.CleanupExpired(force)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.log(slog.LevelInfo, "admin cleaned up expired expert spaces", "removed_spaces", removedSpaces, "removed_profiles", removedProfiles)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"removed_spaces":   removedSpaces,
		"removed_profiles": removedProfiles,
	})
}
func (h *Handler) writeConfigUpdate(w http.ResponseWriter, updated config.Config, err error, event string, attrs ...any) {
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.log(slog.LevelInfo, event, attrs...)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": updated})
}
func routeLogs(h *Handler, w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		limit = min(n, 500)
	}
	lines := []string{}
	if h.logMgr != nil {
		level := strings.TrimSpace(r.URL.Query().Get("level"))
		if strings.EqualFold(level, "all") {
			level = ""
		}
		var err error
		lines, err = h.logMgr.ReadRecentLines(limit, level)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read log lines")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines, "count": len(lines)})
}
func (h *Handler) verifyAdminPostSecurity(w http.ResponseWriter, r *http.Request, requireJSON bool) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writeError(w, http.StatusForbidden, "cross-origin admin request blocked")
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		expectedHost := r.Host
		res := clientip.NewResolver(h.cfgMgr.Snapshot().TrustedProxies)
		if fh := res.ForwardedHost(r); fh != "" {
			expectedHost = fh
		}
		if u, err := url.Parse(origin); err != nil || !strings.EqualFold(u.Host, expectedHost) {
			writeError(w, http.StatusForbidden, "cross-origin admin request blocked")
			return false
		}
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" && !requireJSON {
		return true
	}
	if mediaType, _, err := mime.ParseMediaType(ct); err == nil && strings.EqualFold(mediaType, "application/json") {
		return true
	}
	writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
	return false
}
