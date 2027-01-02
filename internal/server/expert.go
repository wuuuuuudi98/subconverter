package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"subconverter/internal/clientip"
	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/filter"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/model"
	"subconverter/internal/profile"
	"subconverter/internal/report"
)

type expertHandler struct {
	cfgMgr       *config.Manager
	logMgr       *logging.Manager
	metricsStore *metrics.Store
	store        *profile.Store
	limiter      *profile.RateLimiter
	imports      importCache
}

func newExpertHandler(cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store, store *profile.Store) *expertHandler {
	return &expertHandler{
		cfgMgr:       cfgMgr,
		logMgr:       logMgr,
		metricsStore: metricsStore,
		store:        store,
		limiter:      profile.NewRateLimiter(cfgMgr.Snapshot),
	}
}

func writeExpertJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeExpertErr(w http.ResponseWriter, status int, msg string) {
	writeExpertJSON(w, status, map[string]string{"error": msg})
}

func mapProfileErr(err error) (int, string) {
	switch {
	case errors.Is(err, profile.ErrDisabled), errors.Is(err, profile.ErrSelfRegisterDisabled), errors.Is(err, profile.ErrStaticNodesDisabled):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, profile.ErrUnauthorized):
		return http.StatusUnauthorized, err.Error()
	case errors.Is(err, profile.ErrNotFound):
		return http.StatusNotFound, err.Error()
	case errors.Is(err, profile.ErrQuotaExceeded):
		return http.StatusTooManyRequests, err.Error()
	case errors.Is(err, errImportedModulesMissing):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, profile.ErrInvalidInput):
		if err.Error() == profile.ErrInvalidInput.Error() {
			return http.StatusBadRequest, "请求参数不合法，请检查填写内容"
		}
		return http.StatusBadRequest, err.Error()
	default:
		return http.StatusInternalServerError, "internal profile error"
	}
}

func (eh *expertHandler) clientIP(r *http.Request) string {
	return clientip.NewResolver(eh.cfgMgr.Snapshot().TrustedProxies).ClientIPFromRequest(r)
}

func (eh *expertHandler) requireStore(w http.ResponseWriter) bool {
	if eh.store == nil {
		writeExpertErr(w, http.StatusServiceUnavailable, "expert profile store is not initialized")
		return false
	}
	if !eh.cfgMgr.Snapshot().ExpertEnabled {
		writeExpertErr(w, http.StatusForbidden, profile.ErrDisabled.Error())
		return false
	}
	return true
}

func (eh *expertHandler) authSpace(w http.ResponseWriter, r *http.Request) (profile.Space, int, bool) {
	if !eh.requireStore(w) {
		return profile.Space{}, 0, false
	}
	key := strings.TrimSpace(r.Header.Get("X-Space-Key"))
	if key == "" {
		writeExpertErr(w, http.StatusUnauthorized, "missing X-Space-Key header")
		return profile.Space{}, 0, false
	}
	ip := eh.clientIP(r)
	sp, effMax, err := eh.store.AuthenticateSpace(key)
	if err != nil {
		if errors.Is(err, profile.ErrUnauthorized) {
			if !eh.limiter.Allow(ip, "auth_fail") {
				writeExpertErr(w, http.StatusTooManyRequests, "too many invalid space key attempts")
				return profile.Space{}, 0, false
			}
		}
		code, msg := mapProfileErr(err)
		writeExpertErr(w, code, msg)
		return profile.Space{}, 0, false
	}
	return sp, effMax, true
}

func (eh *expertHandler) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var caps profile.Capabilities
	if eh.store != nil {
		caps = eh.store.Capabilities()
	} else {
		cfg := eh.cfgMgr.Snapshot()
		caps = profile.Capabilities{
			Enabled:             false,
			SelfRegister:        cfg.ExpertSelfRegister,
			AllowStaticNodes:    cfg.ExpertAllowStaticNodes,
			MaxProfilesPerSpace: cfg.ExpertMaxProfilesPerSpace,
			CacheMode:           cfg.ExpertCacheMode,
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(caps)
	}
}

func (eh *expertHandler) handleSpaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !eh.requireStore(w) {
		return
	}
	if !eh.limiter.Allow(eh.clientIP(r), "create_space") {
		writeExpertErr(w, http.StatusTooManyRequests, "rate limit exceeded for creating space")
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if r.Body != nil {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
		if err != nil {
			writeExpertErr(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeExpertErr(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
		}
	}
	sp, plainKey, err := eh.store.CreateSpace(req.Label, false, 0)
	if err != nil {
		code, msg := mapProfileErr(err)
		writeExpertErr(w, code, msg)
		return
	}
	writeExpertJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"space_key": plainKey,
		"space":     sp,
	})
}

func (eh *expertHandler) handleSpaceMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sp, effMax, ok := eh.authSpace(w, r)
	if !ok {
		return
	}
	list, err := eh.store.ListProfiles(sp.OwnerID)
	if err != nil {
		code, msg := mapProfileErr(err)
		writeExpertErr(w, code, msg)
		return
	}
	if list == nil {
		list = []profile.ProfileSummary{}
	}
	writeExpertJSON(w, http.StatusOK, map[string]any{
		"space":        sp,
		"max_profiles": effMax,
		"profiles":     list,
	})
}

func (eh *expertHandler) handleProfilesRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sp, _, ok := eh.authSpace(w, r)
	if !ok {
		return
	}
	if !eh.limiter.Allow(eh.clientIP(r), "write_profile") {
		writeExpertErr(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	var in profile.ProfileInput
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, profile.MaxProfileJSONBytes))
	if err != nil || json.Unmarshal(body, &in) != nil {
		writeExpertErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := validateProfileTargetAndTemplate(in.Target, in.Template); err != nil {
		writeExpertErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(in.StaticNodes) > profile.MaxStaticNodesBytes {
		writeExpertErr(w, http.StatusBadRequest, staticNodesTooLargeMsg())
		return
	}
	finish, err := eh.resolveBase(sp.OwnerID, "", &in, true)
	if err != nil {
		writeExpertErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cleanModulesInput(&in); err != nil {
		if finish != nil {
			finish(false)
		}
		code, msg := mapProfileErr(err)
		writeExpertErr(w, code, msg)
		return
	}
	created, err := eh.store.CreateProfile(sp.OwnerID, in)
	if err != nil {
		if finish != nil {
			finish(false)
		}
		code, msg := mapProfileErr(err)
		writeExpertErr(w, code, msg)
		return
	}
	if finish != nil {
		finish(true)
	} else if in.ImportID != "" {
		eh.imports.burn(sp.OwnerID, in.ImportID)
	}
	writeExpertJSON(w, http.StatusOK, created)
}

func (eh *expertHandler) handleProfileItem(w http.ResponseWriter, r *http.Request) {
	sp, _, ok := eh.authSpace(w, r)
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/expert/profiles/")
	if rest == "" {
		writeExpertErr(w, http.StatusNotFound, "not found")
		return
	}
	if strings.HasSuffix(rest, "/rotate-token") {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !eh.limiter.Allow(eh.clientIP(r), "write_profile") {
			writeExpertErr(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		id := strings.TrimSuffix(rest, "/rotate-token")
		if id == "" || strings.Contains(id, "/") {
			writeExpertErr(w, http.StatusNotFound, "not found")
			return
		}
		updated, err := eh.store.RotateSubToken(sp.OwnerID, id)
		if err != nil {
			code, msg := mapProfileErr(err)
			writeExpertErr(w, code, msg)
			return
		}
		writeExpertJSON(w, http.StatusOK, updated)
		return
	}
	if strings.Contains(rest, "/") {
		writeExpertErr(w, http.StatusNotFound, "not found")
		return
	}
	id := rest
	switch r.Method {
	case http.MethodGet:
		p, err := eh.store.GetProfile(sp.OwnerID, id)
		if err != nil {
			code, msg := mapProfileErr(err)
			writeExpertErr(w, code, msg)
			return
		}
		if p.Target == string(model.TargetMihomo) && p.Modules != nil {
			mods := *p.Modules
			mods.DNS = emit.FormatInlineYAML(mods.DNS)
			p.Modules = &mods
		}
		writeExpertJSON(w, http.StatusOK, p)
	case http.MethodPut:
		if !eh.limiter.Allow(eh.clientIP(r), "write_profile") {
			writeExpertErr(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		var in profile.ProfileInput
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, profile.MaxProfileJSONBytes))
		if err != nil || json.Unmarshal(body, &in) != nil {
			writeExpertErr(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if err := validateProfileTargetAndTemplate(in.Target, in.Template); err != nil {
			writeExpertErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(in.StaticNodes) > profile.MaxStaticNodesBytes {
			writeExpertErr(w, http.StatusBadRequest, staticNodesTooLargeMsg())
			return
		}
		finish, err := eh.resolveBase(sp.OwnerID, id, &in, true)
		if err != nil {
			writeExpertErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := cleanModulesInput(&in); err != nil {
			if finish != nil {
				finish(false)
			}
			code, msg := mapProfileErr(err)
			writeExpertErr(w, code, msg)
			return
		}
		updated, err := eh.store.UpdateProfile(sp.OwnerID, id, in)
		if err != nil {
			if finish != nil {
				finish(false)
			}
			code, msg := mapProfileErr(err)
			writeExpertErr(w, code, msg)
			return
		}
		if finish != nil {
			finish(true)
		} else if in.ImportID != "" {
			eh.imports.burn(sp.OwnerID, in.ImportID)
		}
		writeExpertJSON(w, http.StatusOK, updated)
	case http.MethodDelete:
		if !eh.limiter.Allow(eh.clientIP(r), "write_profile") {
			writeExpertErr(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		if err := eh.store.DeleteProfile(sp.OwnerID, id); err != nil {
			code, msg := mapProfileErr(err)
			writeExpertErr(w, code, msg)
			return
		}
		writeExpertJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type previewRequest struct {
	profile.ProfileInput
	Refresh   bool   `json:"refresh"`
	ProfileID string `json:"profile_id"`
}

type previewNodeItem struct {
	Name            string `json:"name"`
	Type            string `json:"type"`
	Server          string `json:"server"`
	Port            int    `json:"port"`
	UnderlyingProxy string `json:"underlying_proxy,omitempty"`
}

func (eh *expertHandler) handlePreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sp, _, ok := eh.authSpace(w, r)
	if !ok {
		return
	}
	if !eh.limiter.Allow(eh.clientIP(r), "preview") {
		writeExpertErr(w, http.StatusTooManyRequests, "rate limit exceeded for preview")
		return
	}
	var req previewRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, profile.MaxProfileJSONBytes))
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeExpertErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	cfg := eh.cfgMgr.Snapshot()
	if strings.TrimSpace(req.StaticNodes) != "" && !cfg.ExpertAllowStaticNodes {
		writeExpertErr(w, http.StatusForbidden, profile.ErrStaticNodesDisabled.Error())
		return
	}
	if len(req.StaticNodes) > profile.MaxStaticNodesBytes {
		writeExpertErr(w, http.StatusBadRequest, staticNodesTooLargeMsg())
		return
	}
	if _, err := eh.resolveBase(sp.OwnerID, req.ProfileID, &req.ProfileInput, false); err != nil {
		writeExpertErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := cleanModulesInput(&req.ProfileInput); err != nil {
		code, msg := mapProfileErr(err)
		writeExpertErr(w, code, msg)
		return
	}
	draft := profile.Profile{
		URLs:        cleanURLsList(req.URLs),
		StaticNodes: req.StaticNodes,
		Target:      req.Target,
		Ver:         req.Ver,
		Template:    req.Template,
		List:        req.List,
		Interval:    req.Interval,
		Filename:    req.Filename,
		Strict:      req.Strict == nil || *req.Strict,
		SkipFailed:  req.SkipFailed,
		Options:     req.Options,
		Chains:      req.Chains,
		Modules:     req.Modules,
		Base:        req.Base,
	}
	if len(draft.URLs) == 0 && strings.TrimSpace(draft.StaticNodes) == "" {
		writeExpertErr(w, http.StatusBadRequest, "at least one subscription URL or static node is required")
		return
	}
	p, err := convertParamsFromProfile(draft, r.Header.Get("User-Agent"), nil)
	if err != nil {
		writeExpertErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var allNodes []model.Proxy
	var userInfo string
	badLines := 0
	cacheHit := false
	configs := []profile.SourceConfig{}
	warnings := []string{}
	p.DetectConfig = true
	if len(p.URLs) > 0 {
		if !cfg.AllowGetFetch {
			writeExpertErr(w, http.StatusForbidden, "server-side URL fetch is disabled")
			return
		}
		upUA := upstreamUserAgent(r.Header.Get("User-Agent"))
		urlsHash := computeURLsHash(p.URLs, p.SkipFailed, cfg.AllowPrivateFetch, upUA)
		if !req.Refresh {
			if snap, hit := eh.store.GetPreviewCache(urlsHash); hit {
				allNodes = append(allNodes, snap.Nodes...)
				userInfo = snap.UserInfo
				badLines += snap.BadLines
				configs = append(configs, snap.Configs...)
				warnings = append(warnings, snap.Warnings...)
				cacheHit = true
			}
		}
		if !cacheHit {
			timeout := time.Duration(cfg.FetchTimeoutSec) * time.Second
			maxBytes := int64(cfg.MaxBodyMB) << 20
			srcs, ferr := fetchSources(r.Context(), p, upUA, timeout, maxBytes, cfg.AllowPrivateFetch)
			if ferr != nil {
				code, msg := fetchErrorStatus(ferr)
				writeExpertErr(w, code, msg)
				return
			}
			tmp := &convRun{p: p}
			fetched := tmp.mergeSources(r, eh.logMgr, srcs)
			if tmp.warnings != nil {
				warnings = tmp.warnings
			}
			for i, src := range srcs {
				if src.config != "" {
					configs = append(configs, profile.SourceConfig{Index: i, Target: src.config})
				}
			}
			eh.store.PutPreviewCache(urlsHash, profile.CachedSnapshot{
				Nodes:     fetched,
				UserInfo:  tmp.userInfo,
				BadLines:  tmp.badLines,
				FetchedOK: tmp.fetchedOK,
				URLsHash:  urlsHash,
				CachedAt:  time.Now().UTC(),
				Configs:   configs,
				Warnings:  warnings,
			})
			allNodes = append(allNodes, fetched...)
			userInfo = tmp.userInfo
			badLines += tmp.badLines
		}
	}
	if strings.TrimSpace(draft.StaticNodes) != "" {
		pr := parseStaticNodes(draft.StaticNodes)
		badLines += pr.BadLines
		srcID := len(p.URLs) + 1
		for i := range pr.Nodes {
			pr.Nodes[i].SourceID = srcID
		}
		allNodes = append(allNodes, pr.Nodes...)
	}
	if len(allNodes) > maxConvertNodes {
		writeExpertErr(w, http.StatusRequestEntityTooLarge, "node count exceeds limit")
		return
	}
	transformed := filter.ApplyWithOptions(allNodes, p.transformOptions())
	nodeItems := make([]previewNodeItem, 0, len(transformed))
	for _, n := range transformed {
		nodeItems = append(nodeItems, previewNodeItem{
			Name:            n.Name,
			Type:            string(n.Type),
			Server:          n.Server,
			Port:            n.Port,
			UnderlyingProxy: n.UnderlyingProxy,
		})
	}
	st := &convRun{p: p, nodes: transformed, rep: report.New(), userInfo: userInfo, badLines: badLines}
	cfgPreview := ""
	if len(transformed) > 0 {
		out, status, msg := renderExport(r, cfg, st)
		if status == http.StatusOK {
			cfgPreview = out
		} else if status == http.StatusRequestEntityTooLarge {
			writeExpertErr(w, http.StatusRequestEntityTooLarge, msg)
			return
		}
	}
	tightenWriteDeadline(w)
	writeExpertJSON(w, http.StatusOK, map[string]any{
		"nodes":              nodeItems,
		"raw_count":          len(allNodes),
		"filtered_count":     len(transformed),
		"exported_nodes":     st.rep.ExportedNodes,
		"skipped_nodes":      st.rep.SkippedNodes,
		"degraded_params":    st.rep.DegradedParams,
		"skipped_by_reason":  st.rep.SkippedByReason,
		"degraded_by_reason": st.rep.DegradedByReason,
		"bad_lines":          badLines,
		"user_info":          userInfo,
		"cache_hit":          cacheHit,
		"config_preview":     cfgPreview,
		"configs":            configs,
		"warnings":           warnings,
	})
}

func (eh *expertHandler) handleShortSub(w http.ResponseWriter, r *http.Request) {
	start, statusCode := time.Now(), http.StatusOK
	st := &convRun{p: defaultConvertParams, rep: report.New()}
	defer func() {
		eh.metricsStore.RecordConversion(r.Method, st.p.Target, st.p.Ver, statusCode, st.rep)
		if eh.logMgr != nil {
			eh.logMgr.Logger().Info("conversion request finished",
				"request_id", RequestIDFromContext(r.Context()), "method", r.Method, "path", "/p/<redacted>",
				"status", statusCode, "target", string(st.p.Target), "ver", int(st.p.Ver), "template", st.p.Template,
				"user_agent", logging.SanitizeLogValue(r.Header.Get("User-Agent"), 128),
				"duration_ms", time.Since(start).Milliseconds(), "upstream_ms", st.upstreamElapsed.Milliseconds(),
				"raw_nodes", st.rawNodeCount, "filtered_nodes", len(st.nodes), "bad_lines", st.badLines,
				"exported_nodes", st.rep.ExportedNodes, "skipped_nodes", st.rep.SkippedNodes, "degraded_params", st.rep.DegradedParams,
			)
		}
	}()
	statusCode = eh.runShortSub(w, r, st)
}

func (eh *expertHandler) runShortSub(w http.ResponseWriter, r *http.Request, st *convRun) int {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		return writeConvertError(w, r, http.StatusMethodNotAllowed, "method not allowed")
	}
	if eh.store == nil {
		return writeConvertError(w, r, http.StatusServiceUnavailable, "expert profile store is not initialized")
	}
	cfg := eh.cfgMgr.Snapshot()
	if !cfg.ExpertEnabled {
		return writeConvertError(w, r, http.StatusForbidden, profile.ErrDisabled.Error())
	}
	token := strings.TrimPrefix(r.URL.Path, "/p/")
	if token == "" || strings.Contains(token, "/") {
		return writeConvertError(w, r, http.StatusNotFound, "not found")
	}
	prof, snapGen, err := eh.store.ResolveBySubTokenWithGen(token)
	if err != nil {
		code, msg := mapProfileErr(err)
		return writeConvertError(w, r, code, msg)
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return writeConvertError(w, r, http.StatusBadRequest, "invalid query string")
	}
	p, err := convertParamsFromProfile(prof, r.Header.Get("User-Agent"), q)
	if err != nil {
		return writeConvertError(w, r, http.StatusBadRequest, err.Error())
	}
	st.p = p

	var allNodes []model.Proxy
	cacheStatus := ""
	if len(p.URLs) > 0 {
		if !cfg.AllowGetFetch {
			return writeConvertError(w, r, http.StatusForbidden, "server-side URL fetch is disabled")
		}
		upUA := upstreamUserAgent(r.Header.Get("User-Agent"))
		urlsHash := computeURLsHash(p.URLs, p.SkipFailed, cfg.AllowPrivateFetch, upUA)
		if snap, hit, _ := eh.store.GetSnapshot(prof.OwnerID, prof.ID, urlsHash, false); hit {
			allNodes = append(allNodes, snap.Nodes...)
			st.userInfo = snap.UserInfo
			st.badLines += snap.BadLines
			st.rawNodeCount += len(snap.Nodes)
			st.fetchedOK += snap.FetchedOK
			cacheStatus = "hit"
		} else {
			fetchStart := time.Now()
			timeout := time.Duration(cfg.FetchTimeoutSec) * time.Second
			maxBytes := int64(cfg.MaxBodyMB) << 20
			srcs, ferr := fetchSources(r.Context(), p, upUA, timeout, maxBytes, cfg.AllowPrivateFetch)
			st.upstreamElapsed = time.Since(fetchStart)
			var fetched []model.Proxy
			if ferr == nil {
				fetched = st.mergeSources(r, eh.logMgr, srcs)
			}
			if ferr != nil || len(fetched) == 0 {
				if snap, hit, stale := eh.store.GetSnapshot(prof.OwnerID, prof.ID, urlsHash, true); hit && stale && len(snap.Nodes) > 0 {
					allNodes = append(allNodes, snap.Nodes...)
					st.userInfo = snap.UserInfo
					st.badLines += snap.BadLines
					st.rawNodeCount += len(snap.Nodes)
					st.fetchedOK += snap.FetchedOK
					cacheStatus = "stale"
				} else if ferr != nil {
					code, msg := fetchErrorStatus(ferr)
					return writeConvertError(w, r, code, msg)
				}
			} else {
				eh.store.PutSnapshotIfGen(prof.OwnerID, prof.ID, snapGen, profile.CachedSnapshot{
					Nodes:     fetched,
					UserInfo:  st.userInfo,
					BadLines:  st.badLines,
					FetchedOK: st.fetchedOK,
					URLsHash:  urlsHash,
					CachedAt:  time.Now().UTC(),
				})
				allNodes = append(allNodes, fetched...)
				cacheStatus = "miss"
			}
		}
	}
	if strings.TrimSpace(prof.StaticNodes) != "" && cfg.ExpertAllowStaticNodes {
		pr := parseStaticNodes(prof.StaticNodes)
		st.badLines += pr.BadLines
		st.rawNodeCount += len(pr.Nodes)
		srcID := len(p.URLs) + 1
		for i := range pr.Nodes {
			pr.Nodes[i].SourceID = srcID
		}
		allNodes = append(allNodes, pr.Nodes...)
	}
	if len(allNodes) > maxConvertNodes {
		return writeConvertError(w, r, http.StatusRequestEntityTooLarge, "node count exceeds limit")
	}
	st.nodes = filter.ApplyWithOptions(allNodes, p.transformOptions())
	if len(st.nodes) == 0 {
		return writeConvertError(w, r, http.StatusBadRequest, "no valid nodes after merging and filtering")
	}
	if cacheStatus != "" {
		w.Header().Set("X-Sub-Cache", cacheStatus)
	}
	return writeExport(w, r, cfg, st)
}

func resolveTargetString(raw, ua string) (model.Target, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return targetFromUA(ua), nil
	case "mihomo", "clash", "clashr", "clash-verge", "flclash", "clash-party", "stash":
		return model.TargetMihomo, nil
	case "surge":
		return model.TargetSurge, nil
	case "loon":
		return model.TargetLoon, nil
	case "quanx", "qx", "quantumult-x":
		return model.TargetQuanX, nil
	case "shadowrocket", "sr":
		return model.TargetShadowrocket, nil
	case "singbox", "sing-box", "hiddify":
		return model.TargetSingBox, nil
	case "surfboard":
		return model.TargetSurfboard, nil
	case "mixed", "v2ray", "base64":
		return model.TargetMixed, nil
	default:
		return "", errors.New("invalid target")
	}
}

func validateProfileTargetAndTemplate(rawTarget, rawTemplate string) error {
	t, err := resolveTargetString(rawTarget, "")
	if err != nil {
		return err
	}
	tmpl := strings.TrimSpace(rawTemplate)
	if tmpl == "" || strings.EqualFold(tmpl, "default") || tmpl == profile.ImportedTemplate {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(rawTarget), "auto") || t == model.TargetMixed || t == model.TargetShadowrocket {
		if _, ok := emit.NormalizeTemplate(tmpl); !ok {
			return errors.New("invalid template")
		}
		return nil
	}
	if _, ok := emit.NormalizeTemplateFor(string(t), tmpl); !ok {
		return errors.New("invalid template for selected target")
	}
	return nil
}

func convertParamsFromProfile(prof profile.Profile, ua string, overrides url.Values) (convertParams, error) {
	p := defaultConvertParams
	rawTarget := prof.Target
	if overrides != nil && overrides.Has("target") {
		rawTarget = overrides.Get("target")
	}
	t, err := resolveTargetString(rawTarget, ua)
	if err != nil {
		return convertParams{}, err
	}
	p.Target = t

	ver := prof.Ver
	if overrides != nil && overrides.Has("ver") {
		switch strings.TrimSpace(overrides.Get("ver")) {
		case "5":
			ver = 5
		case "6":
			ver = 6
		default:
			return convertParams{}, errors.New("invalid ver: must be 5 or 6")
		}
	}
	if ver == 5 {
		p.Ver = model.SurgeVer5
	} else {
		p.Ver = model.SurgeVer6
	}

	p.List = prof.List
	if overrides != nil && overrides.Has("list") {
		v, err := strconv.ParseBool(strings.TrimSpace(overrides.Get("list")))
		if err != nil {
			return convertParams{}, errors.New("invalid list value")
		}
		p.List = v
	}
	p.IntervalSec = prof.Interval
	if overrides != nil && overrides.Has("interval") {
		n, err := strconv.Atoi(strings.TrimSpace(overrides.Get("interval")))
		if err != nil || n < 0 || n > maxIntervalSec {
			return convertParams{}, errors.New("invalid interval")
		}
		p.IntervalSec = n
	}
	p.Strict = prof.Strict
	p.SkipFailed = prof.SkipFailed

	rawFilename := prof.Filename
	if overrides != nil && overrides.Has("filename") {
		rawFilename = overrides.Get("filename")
	}
	if strings.TrimSpace(rawFilename) == "" {
		rawFilename = prof.Name
	}
	p.Filename = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || strings.ContainsRune(`/\"'`, r) {
			return -1
		}
		return r
	}, strings.TrimSpace(rawFilename))

	for _, rawU := range prof.URLs {
		u := strings.TrimSpace(rawU)
		if u == "" {
			continue
		}
		parsed, perr := url.Parse(u)
		if perr != nil || parsed.Host == "" {
			return convertParams{}, errors.New("invalid url in profile")
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return convertParams{}, errors.New("url scheme must be http or https")
		}
		p.URLs = append(p.URLs, u)
	}
	if len(p.URLs) > maxURLsPerRequest {
		return convertParams{}, errors.New("too many url parameters (max 10)")
	}

	for _, pat := range prof.Options.Include {
		re, rerr := regexp.Compile(pat)
		if rerr != nil {
			return convertParams{}, errors.New("invalid include regex")
		}
		p.Includes = append(p.Includes, re)
	}
	for _, pat := range prof.Options.Exclude {
		re, rerr := regexp.Compile(pat)
		if rerr != nil {
			return convertParams{}, errors.New("invalid exclude regex")
		}
		p.Excludes = append(p.Excludes, re)
	}
	for _, spec := range prof.Options.Rename {
		rr, rerr := filter.ParseRenameSpec(spec)
		if rerr != nil {
			return convertParams{}, errors.New("invalid rename rule")
		}
		p.Renames = append(p.Renames, rr)
	}
	for _, ch := range prof.Chains {
		re, rerr := regexp.Compile(ch.Match)
		if rerr != nil {
			return convertParams{}, errors.New("invalid chain match regex")
		}
		p.Chains = append(p.Chains, filter.ChainRule{
			Name:     strings.TrimSpace(ch.Name),
			Match:    re,
			RawMatch: strings.TrimSpace(ch.Match),
			Dialer:   strings.TrimSpace(ch.Dialer),
		})
	}
	if prof.Modules != nil {
		p.Modules = toEmitModules(prof.Modules)
	}
	p.Emoji = prof.Options.Emoji
	p.SCV = prof.Options.SCV
	p.UDP = prof.Options.UDP
	p.TFO = prof.Options.TFO
	p.FDN = prof.Options.FDN
	p.AppendType = prof.Options.AppendType
	p.Sort = prof.Options.Sort
	p.Expand = prof.Options.Expand

	if prof.Base != nil {
		if string(p.Target) == prof.Base.Target && (overrides == nil || !overrides.Has("template")) {
			p.ResolvedTemplate = emit.ResolveImportedTemplate(prof.Base.Target, prof.Base.Settings)
			p.Template = p.ResolvedTemplate.Name()
			p.Modules.PruneRefs = true
			return p, nil
		}
		// 导入的规则会引用原配置里的规则集，换客户端或模板后不再成立，整体改用内置模板。
		if string(p.Target) != prof.Base.Target && strings.TrimSpace(p.Modules.DNS) != "" {
			p.DropTargetDNS = true
		}
		p.Modules = emit.TemplateModules{}
		prof.Template = ""
	} else {
		rt, rtErr := resolveTargetString(prof.Target, ua)
		targetChanged := rtErr == nil && rt != p.Target
		rawProfTarget := strings.ToLower(strings.TrimSpace(prof.Target))
		autoModuleTarget := rawProfTarget == "" || rawProfTarget == "auto"
		if targetChanged || (autoModuleTarget && prof.Modules != nil) {
			// auto/空来源的模块按 mihomo 语法处理；仅语法兼容且校验通过才保留 DNS，否则清空并记降级。
			if dns := p.Modules.DNS; strings.TrimSpace(dns) != "" {
				srcTarget := rt
				if autoModuleTarget {
					srcTarget = model.TargetMihomo
				}
				keepDNS := false
				switch {
				case srcTarget == model.TargetMihomo && p.Target == model.TargetMihomo:
					keepDNS = emit.CheckModuleDNS("mihomo", dns) == nil
				case !autoModuleTarget && targetChanged &&
					(srcTarget == model.TargetSurge || srcTarget == model.TargetSurfboard) &&
					(p.Target == model.TargetSurge || p.Target == model.TargetSurfboard):
					keepDNS = emit.CheckModuleDNS(string(p.Target), dns) == nil
				}
				if !keepDNS {
					p.Modules.DNS = ""
					p.DropTargetDNS = true
				}
			}
		}
		if targetChanged {
			// 换客户端后原客户端的组附加参数、专属组类型与 JSON 规则不再适用；先复制切片避免改动已保存方案。
			groups := make([]emit.ModuleGroup, len(p.Modules.Groups))
			for i, g := range p.Modules.Groups {
				g.Members = append([]string(nil), g.Members...)
				g.Extra = ""
				switch strings.ToLower(strings.TrimSpace(g.Type)) {
				case "smart":
					g.Type = "url-test"
				case "dest-hash":
					g.Type = "load-balance"
				case "subnet", "ssid":
					g.Type = "select"
					seen := make(map[string]bool, len(g.Members))
					extracted := make([]string, 0, len(g.Members))
					for mi, m := range g.Members {
						policy := ""
						if rt == model.TargetQuanX && mi < 2 {
							policy = strings.TrimSpace(m)
						} else if rt == model.TargetQuanX {
							if idx := strings.LastIndex(m, ":"); idx >= 0 {
								policy = strings.TrimSpace(m[idx+1:])
							} else {
								policy = strings.TrimSpace(m)
							}
						} else if idx := strings.LastIndex(m, "="); idx >= 0 {
							policy = strings.TrimSpace(m[idx+1:])
						} else {
							policy = strings.TrimSpace(m)
						}
						if policy != "" && !seen[policy] {
							seen[policy] = true
							extracted = append(extracted, policy)
						}
					}
					g.Members = extracted
				}
				groups[i] = g
			}
			rules := make([]emit.ModuleRule, 0, len(p.Modules.Rules))
			for _, r := range p.Modules.Rules {
				if strings.ToUpper(strings.TrimSpace(r.Type)) == "JSON" {
					p.DroppedJSONRules++
					continue
				}
				r.Options = ""
				rules = append(rules, r)
			}
			p.Modules.Groups = groups
			p.Modules.Rules = rules
		}
	}

	rawTmpl := prof.Template
	if overrides != nil && overrides.Has("template") {
		rawTmpl = overrides.Get("template")
	}
	if p.Target == model.TargetMixed || p.Target == model.TargetShadowrocket {
		p.Template = emit.DefaultTemplateName()
	} else {
		rt, ok := emit.ResolveTemplateFor(string(p.Target), rawTmpl)
		if !ok && (overrides == nil || !overrides.Has("template")) {
			// When cross-target overriding via ?target=, fall back cleanly to target's effective default if profile's template doesn't exist on the overridden target.
			rt, ok = emit.ResolveTemplateFor(string(p.Target), "")
		}
		if !ok {
			return convertParams{}, errors.New("invalid template for selected target")
		}
		p.Template = rt.Name()
		p.ResolvedTemplate = rt
	}
	return p, nil
}

func toEmitModules(pm *profile.ProfileModules) emit.TemplateModules {
	if pm == nil {
		return emit.TemplateModules{}
	}
	out := emit.TemplateModules{DNS: pm.DNS}
	if len(pm.Groups) > 0 {
		out.Groups = make([]emit.ModuleGroup, len(pm.Groups))
		for i, g := range pm.Groups {
			out.Groups[i] = emit.ModuleGroup{
				Name:      g.Name,
				Type:      g.Type,
				Members:   append([]string(nil), g.Members...),
				URL:       g.URL,
				Interval:  g.Interval,
				Tolerance: g.Tolerance,
				Extra:     g.Extra,
			}
		}
	}
	if len(pm.Rules) > 0 {
		out.Rules = make([]emit.ModuleRule, len(pm.Rules))
		for i, r := range pm.Rules {
			out.Rules[i] = emit.ModuleRule{
				Type:      r.Type,
				Value:     r.Value,
				Policy:    r.Policy,
				NoResolve: r.NoResolve,
				Behavior:  r.Behavior,
				Format:    r.Format,
				Options:   r.Options,
			}
		}
	}
	return out
}

func cleanURLsList(urls []string) []string {
	out := make([]string, 0, len(urls))
	for _, raw := range urls {
		for _, part := range strings.Split(raw, "|") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func computeURLsHash(urls []string, skipFailed, allowPrivate bool, upstreamUA string) string {
	h := sha256.New()
	for _, u := range urls {
		_, _ = io.WriteString(h, u)
		_, _ = h.Write([]byte{0})
	}
	_, _ = io.WriteString(h, strconv.FormatBool(skipFailed)+"|"+strconv.FormatBool(allowPrivate)+"|"+strconv.Itoa(len(upstreamUA))+"|"+upstreamUA)
	return hex.EncodeToString(h.Sum(nil))
}
