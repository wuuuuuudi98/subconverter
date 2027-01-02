package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"subconverter/internal/admin"
	"subconverter/internal/clientip"
	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/fetch"
	"subconverter/internal/filter"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/model"
	"subconverter/internal/parser"
	"subconverter/internal/profile"
	"subconverter/internal/report"
)

func NewRouter(cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store) http.Handler {
	var ps *profile.Store
	if dir := strings.TrimSpace(cfgMgr.Snapshot().ProfileDir); dir != "" {
		if s, err := profile.NewStore(dir, cfgMgr.Snapshot); err == nil {
			ps = s
		} else if logMgr != nil {
			logMgr.Logger().Warn("failed to initialize profile store", "error", err.Error())
		}
	}
	return NewRouterWithProfileStore(cfgMgr, logMgr, metricsStore, ps)
}

func NewRouterWithProfileStore(cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store, profileStore *profile.Store) http.Handler {
	return newRouterWithGate(cfgMgr, logMgr, metricsStore, profileStore, newConvertConcurrencyGate(convertMaxConcurrent))
}

func newRouterWithGate(cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store, profileStore *profile.Store, gate *convertConcurrencyGate) http.Handler {
	if gate.clientKey == nil {
		gate.clientKey = func(r *http.Request) string {
			return clientip.NewResolver(cfgMgr.Snapshot().TrustedProxies).ClientIPFromRequest(r)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, "ok")
		}
	})
	convert := func(w http.ResponseWriter, r *http.Request) { handleConvert(w, r, cfgMgr, logMgr, metricsStore) }
	mux.HandleFunc("/api/convert", gate.wrapFunc(convert))
	mux.HandleFunc("/api/templates", serveTemplatesMeta)
	mux.HandleFunc("/api/templates/modules", serveTemplateModules)
	mux.HandleFunc("/sub", gate.wrapFunc(convert))
	eh := newExpertHandler(cfgMgr, logMgr, metricsStore, profileStore)
	mux.HandleFunc("/api/expert/capabilities", eh.handleCapabilities)
	mux.HandleFunc("/api/expert/spaces", eh.handleSpaces)
	mux.HandleFunc("/api/expert/spaces/me", eh.handleSpaceMe)
	mux.HandleFunc("/api/expert/preview", gate.wrapFunc(eh.handlePreview))
	mux.HandleFunc("/api/expert/import", gate.wrapFunc(eh.handleImport))
	mux.HandleFunc("/api/expert/profiles", eh.handleProfilesRoot)
	mux.HandleFunc("/api/expert/profiles/", eh.handleProfileItem)
	mux.HandleFunc("/p/", gate.wrapFunc(eh.handleShortSub))
	mux.HandleFunc("/", serveIndex)
	if !cfgMgr.Snapshot().AdminEnabled {
		return withMiddleware(mux, logMgr)
	}
	ah := admin.NewHandler(cfgMgr, logMgr, metricsStore, embeddedAdminHTML())
	ah.SetProfileStore(profileStore)
	mux.Handle("/api/admin/", ah)
	return withMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := cfgMgr.Snapshot().AdminPath; r.URL.Path == p || r.URL.Path == p+"/" {
			ah.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}), logMgr)
}
func serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeConvertError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writePrecompressed(w, r, "text/html; charset=utf-8", "no-cache", indexHTMLETag, indexHTML, indexHTMLGzip)
}

func serveTemplateModules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeConvertError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	target := strings.TrimSpace(q.Get("target"))
	name := strings.TrimSpace(q.Get("name"))
	if name == "" {
		name = strings.TrimSpace(q.Get("template"))
	}
	rawJSON, gzJSON, etag, err := emit.ExtractTemplateModulesJSON(target, name)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		}
		writeConvertError(w, r, status, err.Error())
		return
	}
	writePrecompressed(w, r, "application/json; charset=utf-8", "no-cache", etag, rawJSON, gzJSON)
}

func serveTemplatesMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeConvertError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	targets := make(map[string][]emit.TemplateInfo)
	for _, k := range emit.TemplateTargets() {
		targets[k] = emit.ListTemplates(k)
	}
	rawJSON, err := json.Marshal(map[string]any{"default": emit.DefaultTemplateName(), "targets": targets})
	if err != nil {
		writeConvertError(w, r, http.StatusInternalServerError, "failed to encode templates metadata")
		return
	}
	etag := computeStrongETag(rawJSON)
	var gzJSON []byte
	if len(rawJSON) >= 512 && acceptsGzip(r) {
		gzJSON = precompressGzip(rawJSON)
	}
	writePrecompressed(w, r, "application/json; charset=utf-8", "no-cache", etag, rawJSON, gzJSON)
}

type convRun struct {
	p                                  convertParams
	rep                                report.Report
	nodes                              []model.Proxy
	inputBytes, rawNodeCount, badLines int
	fetchedOK                          int
	userInfo                           string
	warnings                           []string
	upstreamElapsed                    time.Duration
}

func handleConvert(w http.ResponseWriter, r *http.Request, cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store) {
	start, statusCode := time.Now(), http.StatusOK
	st := &convRun{p: defaultConvertParams, rep: report.New()}
	defer func() {
		metricsStore.RecordConversion(r.Method, st.p.Target, st.p.Ver, statusCode, st.rep)
		if logMgr != nil {
			logMgr.Logger().Info("conversion request finished", "request_id", RequestIDFromContext(r.Context()), "method", r.Method, "path", r.URL.Path, "status", statusCode, "target", string(st.p.Target), "ver", int(st.p.Ver), "template", st.p.Template, "user_agent", logging.SanitizeLogValue(r.Header.Get("User-Agent"), 128), "duration_ms", time.Since(start).Milliseconds(), "upstream_ms", st.upstreamElapsed.Milliseconds(), "input_bytes", st.inputBytes, "fetched_sources", st.fetchedOK, "raw_nodes", st.rawNodeCount, "filtered_nodes", len(st.nodes), "bad_lines", st.badLines, "exported_nodes", st.rep.ExportedNodes, "skipped_nodes", st.rep.SkippedNodes, "degraded_params", st.rep.DegradedParams, "skipped_by_reason", st.rep.SkippedByReason, "degraded_by_reason", st.rep.DegradedByReason)
		}
	}()
	statusCode = runConvert(w, r, cfgMgr, logMgr, st)
}
func runConvert(w http.ResponseWriter, r *http.Request, cfgMgr *config.Manager, logMgr *logging.Manager, st *convRun) int {
	method := r.Method
	if method != http.MethodPost && method != http.MethodGet && method != http.MethodHead {
		w.Header().Set("Allow", "POST, GET, HEAD")
		return writeConvertError(w, r, http.StatusMethodNotAllowed, "method not allowed")
	}
	p, err := parseConvertParams(r)
	st.p = p
	if err != nil {
		return writeConvertError(w, r, http.StatusBadRequest, err.Error())
	}
	cfg := cfgMgr.Snapshot()
	maxBytes := int64(cfg.MaxBodyMB) << 20
	var nodes []model.Proxy
	emptyMessage := "no valid nodes after parsing and filtering"

	if method == http.MethodPost {
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
		if readErr != nil {
			code := http.StatusBadRequest
			var mbErr *http.MaxBytesError
			if errors.As(readErr, &mbErr) {
				code = http.StatusRequestEntityTooLarge
			}
			return writeConvertError(w, r, code, "request body read failed or exceeds size limit")
		}
		st.inputBytes = len(raw)
		pr := parser.ParseSubscription(string(raw))
		st.badLines, st.rawNodeCount = pr.BadLines, len(pr.Nodes)
		nodes = pr.Nodes
	} else {
		if !cfg.AllowGetFetch {
			return writeConvertError(w, r, http.StatusForbidden, "server-side URL fetch is disabled")
		}
		fetchStart := time.Now()
		timeout := time.Duration(cfg.FetchTimeoutSec) * time.Second
		srcs, err := fetchSources(r.Context(), p, upstreamUserAgent(r.Header.Get("User-Agent")), timeout, maxBytes, cfg.AllowPrivateFetch)
		st.upstreamElapsed = time.Since(fetchStart)
		if err != nil {
			code, msg := fetchErrorStatus(err)
			return writeConvertError(w, r, code, msg)
		}
		nodes = st.mergeSources(r, logMgr, srcs)
		emptyMessage = "no valid nodes after merging and filtering"
	}
	if len(nodes) > maxConvertNodes {
		return writeConvertError(w, r, http.StatusRequestEntityTooLarge, "node count exceeds limit")
	}
	st.nodes = filter.ApplyWithOptions(nodes, p.transformOptions())
	if len(st.nodes) == 0 {
		return writeConvertError(w, r, http.StatusBadRequest, emptyMessage)
	}
	return writeExport(w, r, cfg, st)
}
func (st *convRun) mergeSources(r *http.Request, logMgr *logging.Manager, srcs []sourceFetch) []model.Proxy {
	var nodes []model.Proxy
	for i, src := range srcs {
		st.badLines += src.badLines
		if src.err == nil && len(src.nodes) == 0 && src.providersOnly {
			st.warnings = append(st.warnings, fmt.Sprintf("第 %d 个来源是仅含节点提供者的配置，没有直接节点，已跳过节点合并（可将该来源选作模板）", i+1))
			logWarn(logMgr, r, "upstream source has only node providers and no direct nodes", "source", logging.RedactURL(st.p.URLs[i]), "reason", src.skipReason())
			continue
		}
		if src.err == nil && len(src.nodes) == 0 && src.endpointsOnly {
			st.warnings = append(st.warnings, fmt.Sprintf("第 %d 个来源是仅含 endpoints 的 sing-box 配置，没有可合并的节点，已跳过节点合并（可将该来源选作模板）", i+1))
			logWarn(logMgr, r, "upstream source has only sing-box endpoints and no direct nodes", "source", logging.RedactURL(st.p.URLs[i]), "reason", src.skipReason())
			continue
		}
		if src.err != nil || len(src.nodes) == 0 {
			logWarn(logMgr, r, "skipping failed upstream source", "source", logging.RedactURL(st.p.URLs[i]), "reason", src.skipReason())
			continue
		}
		st.rawNodeCount, st.inputBytes, st.fetchedOK = st.rawNodeCount+len(src.nodes), st.inputBytes+src.bytes, st.fetchedOK+1
		for j := range src.nodes {
			src.nodes[j].SourceID = i + 1
		}
		nodes = append(nodes, src.nodes...)
		if st.userInfo == "" {
			st.userInfo = src.userInfo
		}
	}
	return nodes
}
func writeExport(w http.ResponseWriter, r *http.Request, cfg config.Config, st *convRun) int {
	p := st.p
	out, status, errMsg := renderExport(r, cfg, st)
	if status != http.StatusOK {
		return writeConvertError(w, r, status, errMsg)
	}
	h := w.Header()
	setHeaderMap(h, map[string]string{"X-Converted-Nodes": strconv.Itoa(st.rep.ExportedNodes), "X-Skipped-Nodes": strconv.Itoa(st.rep.SkippedNodes), "X-Degraded-Params": strconv.Itoa(st.rep.DegradedParams), "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8"})
	switch p.Target {
	case model.TargetMihomo:
		h.Set("Content-Type", "text/yaml; charset=utf-8")
	case model.TargetSingBox:
		h.Set("Content-Type", "application/json; charset=utf-8")
	}
	if (p.Target == model.TargetMihomo || p.Target == model.TargetShadowrocket || p.Target == model.TargetSingBox || p.Target == model.TargetLoon) && r.Method != http.MethodPost && p.IntervalSec > 0 {
		h.Set("profile-update-interval", strconv.Itoa(max(1, (p.IntervalSec+3599)/3600)))
	}
	if p.Filename != "" {
		h.Set("Content-Disposition", contentDisposition(p.Filename))
	}
	if r.Method != http.MethodPost && st.userInfo != "" {
		h.Set("Subscription-UserInfo", st.userInfo)
	}
	if st.badLines > 0 {
		h.Set("X-Bad-Lines", strconv.Itoa(st.badLines))
	}
	tightenWriteDeadline(w)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, out)
	}
	return http.StatusOK
}

const convertWriteTimeout = 60 * time.Second

// testWriteTimeoutNanos 仅供测试注入短写超时（纳秒），>0 时覆盖 convertWriteTimeout。
var testWriteTimeoutNanos atomic.Int64

// tightenWriteDeadline 在转换结果写出前收紧连接写截止时间（覆盖 handler 返回后 net/http 写出的结束分块），
// 不 Flush、不清零 deadline，保持小响应自动 Content-Length。依赖 http.Server.WriteTimeout > 0：
// net/http 会在每次新请求读取后重置连接写截止时间，因此 keep-alive 下一请求不会残留该收紧值。
// statusWriter 已实现 Unwrap，ResponseController 能穿透到 net/http 底层 response。
func tightenWriteDeadline(w http.ResponseWriter) {
	d := convertWriteTimeout
	if v := testWriteTimeoutNanos.Load(); v > 0 {
		d = time.Duration(v)
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

func renderExport(r *http.Request, cfg config.Config, st *convRun) (string, int, string) {
	if len(st.nodes) > maxConvertNodes {
		return "", http.StatusRequestEntityTooLarge, "node count exceeds limit"
	}
	p := st.p
	var out string
	var err error
	managed := ""
	if (p.Target == model.TargetSurge || p.Target == model.TargetSurfboard) && r.Method != http.MethodPost && !p.List && p.IntervalSec > 0 {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			scheme = "https"
		}
		managed = fmt.Sprintf("#!MANAGED-CONFIG %s://%s%s interval=%d strict=%t", scheme, r.Host, r.URL.RequestURI(), p.IntervalSec, p.Strict)
	}
	var exportedNames []string
	switch p.Target {
	case model.TargetMihomo:
		if p.List {
			out, st.rep, err = emit.ExportMihomoList(st.nodes)
		} else if !p.Modules.IsEmpty() {
			out, st.rep, err = emit.ExportMihomoWithModules(st.nodes, p.ResolvedTemplate, p.Modules)
		} else {
			out, st.rep, err = emit.ExportMihomoResolved(st.nodes, p.ResolvedTemplate)
		}
		if err != nil {
			return "", http.StatusInternalServerError, "failed to export mihomo configuration"
		}
	case model.TargetSurge:
		if p.List {
			out, st.rep = emit.ExportSurgeList(st.nodes, p.Ver)
		} else {
			out, st.rep, exportedNames = emit.ExportSurgeResolvedWithNames(st.nodes, p.Ver, managed, p.ResolvedTemplate)
		}
	case model.TargetLoon:
		if p.List {
			out, st.rep = emit.ExportLoonList(st.nodes)
		} else {
			out, st.rep, exportedNames = emit.ExportLoonResolvedWithNames(st.nodes, managed, p.ResolvedTemplate)
		}
	case model.TargetQuanX:
		if p.List {
			out, st.rep = emit.ExportQuanXList(st.nodes)
		} else {
			out, st.rep, exportedNames = emit.ExportQuanXResolvedWithNames(st.nodes, managed, p.ResolvedTemplate)
		}
	case model.TargetSurfboard:
		if p.List {
			out, st.rep = emit.ExportSurfboardList(st.nodes)
		} else {
			out, st.rep, exportedNames = emit.ExportSurfboardResolvedWithNames(st.nodes, managed, p.ResolvedTemplate)
		}
	case model.TargetSingBox:
		if p.List {
			out, st.rep, err = emit.ExportSingBoxList(st.nodes)
		} else if !p.Modules.IsEmpty() {
			out, st.rep, err = emit.ExportSingBoxWithModules(st.nodes, p.ResolvedTemplate, p.Modules)
		} else {
			out, st.rep, err = emit.ExportSingBoxResolved(st.nodes, p.ResolvedTemplate)
		}
		if err != nil {
			return "", http.StatusInternalServerError, "failed to export sing-box configuration"
		}
	case model.TargetShadowrocket:
		out, st.rep = emit.ExportShadowrocket(st.nodes, p.List, p.Filename)
	case model.TargetMixed:
		out, st.rep = emit.ExportMixed(st.nodes, p.List)
	}
	if !p.List && !p.Modules.IsEmpty() && (p.Target == model.TargetSurge || p.Target == model.TargetSurfboard || p.Target == model.TargetLoon || p.Target == model.TargetQuanX) {
		out = emit.ApplyTemplateModules(p.Target, out, p.Modules, exportedNames, &st.rep)
	}
	for i := 0; i < p.DroppedJSONRules; i++ {
		st.rep.AddDegrade("rule_json_dropped")
	}
	if p.DropTargetDNS {
		st.rep.AddDegrade("dns_target_dropped")
	}
	if p.FDN != nil && !*p.FDN && st.rep.SkippedNodes > 0 {
		return "", http.StatusBadRequest, fmt.Sprintf("fdn=false: %d unsupported or invalid nodes cannot be exported", st.rep.SkippedNodes)
	}
	if st.rep.ExportedNodes == 0 {
		return "", http.StatusBadRequest, "no exportable nodes for selected target"
	}
	if p.Expand && !p.List {
		timeout := time.Duration(cfg.FetchTimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		var expandBudget atomic.Int64
		expandBudget.Store(8 << 20)
		reserveExpand := func(n int64) bool { return expandBudget.Add(-n) >= 0 }
		fetchRule := func(ctx context.Context, rawURL string) ([]byte, error) {
			if !cfg.AllowGetFetch {
				return nil, errors.New("rule-set fetch disabled by allow_get_fetch")
			}
			if expandBudget.Load() <= 0 {
				return nil, fetch.ErrTooLarge
			}
			res, ferr := fetch.FetchWithOptions(ctx, rawURL, "clash.meta", timeout, 2<<20, fetch.Options{AllowPrivate: cfg.AllowPrivateFetch, Reserve: reserveExpand})
			if ferr != nil {
				return nil, ferr
			}
			return res.Body, nil
		}
		expanded, degraded := emit.ExpandRulesWithOptions(r.Context(), p.Target, out, fetchRule, emit.ExpandOptions{AllowPrivate: cfg.AllowPrivateFetch})
		out = expanded
		for i := 0; i < degraded; i++ {
			st.rep.AddDegrade("rule_expand_failed")
		}
	}
	if len(out) > maxConvertOutputBytes {
		return "", http.StatusRequestEntityTooLarge, "converted output exceeds size limit"
	}
	return out, http.StatusOK, ""
}

type sourceFetch struct {
	nodes           []model.Proxy
	userInfo        string
	err             error
	badLines, bytes int
	config          string
	providersOnly   bool
	endpointsOnly   bool
}

var (
	errZeroNodes    = errors.New("upstream source yielded zero valid nodes")
	errSrcCancelled = errors.New("source fetch cancelled by peer failure")
)

func (s sourceFetch) skipReason() string {
	if s.err != nil {
		return classifyFetchError(s.err)
	}
	if s.providersOnly {
		return "providers_only"
	}
	if s.endpointsOnly {
		return "endpoints_only"
	}
	return "zero_nodes"
}
func fetchSources(ctx context.Context, p convertParams, ua string, fetchTimeout time.Duration, maxBytes int64, allowPrivate bool) ([]sourceFetch, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := make([]sourceFetch, len(p.URLs))
	var remaining atomic.Int64
	remaining.Store(maxBytes)
	reserve := func(n int64) bool { return remaining.Add(-n) >= 0 }
	var wg sync.WaitGroup
	for i, rawURL := range p.URLs {
		wg.Add(1)
		go func(i int, rawURL string) {
			defer wg.Done()
			if ctx.Err() != nil {
				out[i].err = errSrcCancelled
				return
			}
			res, ferr := fetch.FetchWithOptions(ctx, rawURL, ua, fetchTimeout, maxBytes, fetch.Options{AllowPrivate: allowPrivate, Reserve: reserve})
			if ferr != nil {
				out[i].err = ferr
				if ctx.Err() != nil && !isFatalFetchErr(ferr) {
					out[i].err = errSrcCancelled
				} else if !p.SkipFailed {
					cancel()
				}
				return
			}
			pr := parser.ParseSubscription(string(res.Body))
			out[i] = sourceFetch{nodes: pr.Nodes, userInfo: res.UserInfo, badLines: pr.BadLines, bytes: len(res.Body)}
			if len(pr.Nodes) == 0 && emit.ConfigHasProviders(string(res.Body)) {
				out[i].providersOnly = true
			}
			if len(pr.Nodes) == 0 && !out[i].providersOnly && isSingBoxEndpointsOnlyBody(string(res.Body)) {
				out[i].endpointsOnly = true
			}
			if p.DetectConfig {
				out[i].config = emit.DetectFullConfig(string(res.Body))
			}
		}(i, rawURL)
	}
	wg.Wait()
	if p.SkipFailed {
		if remaining.Load() < 0 {
			return nil, fetch.ErrTooLarge
		}
	} else {
		for _, src := range out {
			switch {
			case errors.Is(src.err, errSrcCancelled):
				continue
			case src.err != nil:
				return nil, src.err
			case len(src.nodes) == 0 && !src.providersOnly && !src.endpointsOnly:
				return nil, errZeroNodes
			}
		}
	}
	return out, nil
}

// isSingBoxEndpointsOnlyBody 窄判断是 outbounds 缺省/为空且 endpoints 非空的 sing-box 完整配置。
func isSingBoxEndpointsOnlyBody(raw string) bool {
	v, err := parser.ParseJSONCBounded(raw, 8<<20, 64, 1_000_000)
	if err != nil {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return false
	}
	route, ok := m["route"].(map[string]any)
	if !ok || route == nil {
		return false
	}
	if rawOut, exists := m["outbounds"]; exists {
		arr, ok := rawOut.([]any)
		if !ok || len(arr) != 0 {
			return false
		}
	}
	eps, ok := m["endpoints"].([]any)
	return ok && len(eps) > 0
}

func isFatalFetchErr(err error) bool {
	return errors.Is(err, fetch.ErrTooLarge) || errors.Is(err, fetch.ErrInvalidScheme) || errors.Is(err, fetch.ErrPrivateIP)
}
func fetchErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, errZeroNodes):
		return http.StatusBadRequest, "upstream source yielded zero valid nodes"
	case errors.Is(err, fetch.ErrTooLarge):
		return http.StatusRequestEntityTooLarge, "upstream response exceeds size limit"
	case errors.Is(err, fetch.ErrPrivateIP):
		return http.StatusBadRequest, "upstream URL resolved to a blocked private or local address"
	case errors.Is(err, fetch.ErrInvalidScheme):
		return http.StatusBadGateway, "upstream redirect used an invalid scheme"
	default:
		return http.StatusBadGateway, "upstream fetch failed"
	}
}
func upstreamUserAgent(clientUA string) string {
	lower := strings.ToLower(clientUA)
	if strings.Contains(lower, "surge") || strings.Contains(lower, "shadowrocket") {
		return "clash.meta"
	}
	if !strings.Contains(clientUA, "Mozilla/") {
		return clientUA
	}
	for _, token := range []string{"clash", "mihomo", "meta", "stash", "v2ray", "quantumult", "loon", "sing-box", "subconverter", "curl"} {
		if strings.Contains(lower, token) {
			return clientUA
		}
	}
	return "clash.meta"
}
func contentDisposition(filename string) string {
	asciiName := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r >= 32 && r < 127 && r != '"' && r != '\\' {
			return r
		}
		return '_'
	}, filename))
	if asciiName == "" {
		asciiName = "subscription"
	}
	encoded := strings.ReplaceAll(url.QueryEscape(filename), "+", "%20")
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, encoded)
}
func classifyFetchError(err error) string {
	switch {
	case errors.Is(err, fetch.ErrTooLarge):
		return "too_large"
	case errors.Is(err, fetch.ErrInvalidScheme):
		return "invalid_scheme"
	case errors.Is(err, fetch.ErrPrivateIP):
		return "private_ip_blocked"
	case errors.Is(err, fetch.ErrUpstreamStatus):
		return "upstream_status"
	default:
		return "network_error"
	}
}
func logWarn(logMgr *logging.Manager, r *http.Request, msg string, attrs ...any) {
	if logMgr != nil {
		logMgr.Logger().Warn(msg, append([]any{"request_id", RequestIDFromContext(r.Context())}, attrs...)...)
	}
}
func writeConvertError(w http.ResponseWriter, r *http.Request, status int, msg string) int {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	return status
}
