package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"subconverter/internal/admin"
	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/fetch"
	"subconverter/internal/filter"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/model"
	"subconverter/internal/parser"
	"subconverter/internal/report"
)

func NewRouter(cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, "ok")
		}
	})

	mux.HandleFunc("/api/convert", func(w http.ResponseWriter, r *http.Request) {
		handleConvert(w, r, cfgMgr, logMgr, metricsStore)
	})

	mux.HandleFunc("/sub", func(w http.ResponseWriter, r *http.Request) {
		handleConvert(w, r, cfgMgr, logMgr, metricsStore)
	})

	adminEnabled := cfgMgr.Snapshot().AdminEnabled
	var ah http.Handler
	if adminEnabled {
		adminHandler := admin.NewHandler(cfgMgr, logMgr, metricsStore, embeddedAdminHTML())
		ah = adminHandler
		mux.Handle("/api/admin/", ah)
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeConvertError(w, r, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexHTML)
	})

	var root http.Handler = mux
	if ah != nil {
		root = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := cfgMgr.Snapshot().AdminPath
			if r.URL.Path == p || r.URL.Path == p+"/" {
				ah.ServeHTTP(w, r)
				return
			}
			mux.ServeHTTP(w, r)
		})
	}
	return withMiddleware(root, logMgr)
}

func handleConvert(w http.ResponseWriter, r *http.Request, cfgMgr *config.Manager, logMgr *logging.Manager, metricsStore *metrics.Store) {
	start := time.Now()
	method := r.Method
	p := convertParams{Target: model.TargetMihomo, Ver: model.SurgeVer6, Strict: true, Template: emit.DefaultTemplate}

	statusCode := http.StatusOK
	rep := report.New()
	var (
		nodes           []model.Proxy
		rawNodeCount    int
		inputBytes      int
		userInfo        string
		upstreamElapsed time.Duration
		fetchedOK       int
		badLines        int
	)

	defer func() {
		if metricsStore != nil {
			metricsStore.RecordConversion(method, p.Target, p.Ver, statusCode, rep)
		}
		if logMgr != nil {
			logMgr.Logger().Info("conversion request finished",
				"request_id", RequestIDFromContext(r.Context()),
				"method", method,
				"path", r.URL.Path,
				"status", statusCode,
				"target", string(p.Target),
				"ver", int(p.Ver),
				"template", p.Template,
				"user_agent", logging.SanitizeLogValue(r.Header.Get("User-Agent"), 128),
				"duration_ms", time.Since(start).Milliseconds(),
				"upstream_ms", upstreamElapsed.Milliseconds(),
				"input_bytes", inputBytes,
				"fetched_sources", fetchedOK,
				"raw_nodes", rawNodeCount,
				"filtered_nodes", len(nodes),
				"bad_lines", badLines,
				"exported_nodes", rep.ExportedNodes,
				"skipped_nodes", rep.SkippedNodes,
				"degraded_params", rep.DegradedParams,
				"skipped_by_reason", rep.SkippedByReason,
				"degraded_by_reason", rep.DegradedByReason,
			)
		}
	}()

	if method != http.MethodPost && method != http.MethodGet && method != http.MethodHead {
		statusCode = http.StatusMethodNotAllowed
		w.Header().Set("Allow", "POST, GET, HEAD")
		writeConvertError(w, r, statusCode, "method not allowed")
		return
	}

	var err error
	p, err = parseConvertParams(r)
	if err != nil {
		statusCode = http.StatusBadRequest
		writeConvertError(w, r, statusCode, err.Error())
		return
	}

	cfg := cfgMgr.Snapshot()
	maxBytes := cfgMgr.MaxBodyBytes()
	fetchTimeout := cfgMgr.FetchTimeout()

	if method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		raw, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			statusCode = http.StatusBadRequest
			var mbErr *http.MaxBytesError
			if errors.As(readErr, &mbErr) {
				statusCode = http.StatusRequestEntityTooLarge
			}
			writeConvertError(w, r, statusCode, "request body read failed or exceeds size limit")
			return
		}
		inputBytes = len(raw)
		pr := parser.ParseSubscription(string(raw))
		badLines = pr.BadLines
		rawNodeCount = len(pr.Nodes)
		nodes = filter.Apply(pr.Nodes, p.Includes, p.Excludes)
		if len(nodes) == 0 {
			statusCode = http.StatusBadRequest
			writeConvertError(w, r, statusCode, "no valid nodes after parsing and filtering")
			return
		}
	} else {
		if !cfg.AllowGetFetch {
			statusCode = http.StatusForbidden
			writeConvertError(w, r, statusCode, "server-side URL fetch is disabled")
			return
		}
		ua := upstreamUserAgent(r.Header.Get("User-Agent"))
		totalTimeout := fetchTimeout * time.Duration(len(p.URLs))
		if totalTimeout > 60*time.Second {
			totalTimeout = 60 * time.Second
		}
		fetchCtx, cancelFetch := context.WithTimeout(r.Context(), totalTimeout)
		defer cancelFetch()

		var allNodes []model.Proxy
		var totalFetchedBytes int64
		for _, rawURL := range p.URLs {
			remaining := maxBytes - totalFetchedBytes
			if remaining <= 0 {
				statusCode = http.StatusRequestEntityTooLarge
				writeConvertError(w, r, statusCode, "total upstream responses exceed size limit")
				return
			}
			res, fetchErr := fetch.FetchWithOptions(fetchCtx, rawURL, ua, fetchTimeout, remaining, fetch.Options{
				AllowPrivate: cfg.AllowPrivateFetch,
			})
			upstreamElapsed += res.Elapsed
			if fetchErr != nil {
				if p.SkipFailed {
					logWarn(logMgr, r, "skipping failed upstream source",
						"source", logging.RedactURL(rawURL),
						"reason", classifyFetchError(fetchErr),
					)
					continue
				}
				statusCode = http.StatusBadGateway
				msg := "upstream fetch failed"
				if errors.Is(fetchErr, fetch.ErrTooLarge) {
					statusCode = http.StatusRequestEntityTooLarge
					msg = "upstream response exceeds size limit"
				} else if errors.Is(fetchErr, fetch.ErrInvalidScheme) {
					msg = "upstream redirect used an invalid scheme"
				} else if errors.Is(fetchErr, fetch.ErrPrivateIP) {
					statusCode = http.StatusBadRequest
					msg = "upstream URL resolved to a blocked private or local address"
				}
				writeConvertError(w, r, statusCode, msg)
				return
			}
			totalFetchedBytes += int64(len(res.Body))

			pr := parser.ParseSubscription(string(res.Body))
			badLines += pr.BadLines
			if len(pr.Nodes) == 0 {
				if p.SkipFailed {
					logWarn(logMgr, r, "skipping upstream source with zero nodes",
						"source", logging.RedactURL(rawURL),
						"reason", "zero_nodes",
					)
					continue
				}
				statusCode = http.StatusBadRequest
				writeConvertError(w, r, statusCode, "upstream source yielded zero valid nodes")
				return
			}

			inputBytes += len(res.Body)
			rawNodeCount += len(pr.Nodes)
			fetchedOK++
			allNodes = append(allNodes, pr.Nodes...)
			if userInfo == "" && res.UserInfo != "" {
				userInfo = res.UserInfo
			}
		}

		nodes = filter.Apply(allNodes, p.Includes, p.Excludes)
		if len(nodes) == 0 {
			statusCode = http.StatusBadRequest
			writeConvertError(w, r, statusCode, "no valid nodes after merging and filtering")
			return
		}
	}

	managedLine := ""
	if method != http.MethodPost && p.Target == model.TargetSurge && !p.List && p.IntervalSec > 0 {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			scheme = "https"
		}
		fullURL := scheme + "://" + r.Host + r.URL.RequestURI()
		managedLine = fmt.Sprintf("#!MANAGED-CONFIG %s interval=%d strict=%t", fullURL, p.IntervalSec, p.Strict)
	}

	var out string
	switch p.Target {
	case model.TargetMihomo:
		if p.List {
			out, rep, err = emit.ExportMihomoList(nodes)
		} else {
			out, rep, err = emit.ExportMihomoWithTemplate(nodes, p.Template)
		}
		if err != nil {
			statusCode = http.StatusInternalServerError
			writeConvertError(w, r, statusCode, "failed to export mihomo configuration")
			return
		}
	case model.TargetSurge:
		if p.List {
			out, rep = emit.ExportSurgeList(nodes, p.Ver)
		} else {
			out, rep = emit.ExportSurgeWithTemplate(nodes, p.Ver, managedLine, p.Template)
		}
	case model.TargetMixed:
		out, rep = emit.ExportMixed(nodes, p.List)
	}

	if rep.ExportedNodes == 0 {
		statusCode = http.StatusBadRequest
		writeConvertError(w, r, statusCode, "no exportable nodes for selected target")
		return
	}

	if p.Target == model.TargetMihomo {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		if method != http.MethodPost && p.IntervalSec > 0 {
			hours := p.IntervalSec / 3600
			if p.IntervalSec%3600 != 0 {
				hours++
			}
			if hours < 1 {
				hours = 1
			}
			w.Header().Set("profile-update-interval", strconv.Itoa(hours))
		}
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	if p.Filename != "" {
		w.Header().Set("Content-Disposition", contentDisposition(p.Filename))
	}
	if method != http.MethodPost && userInfo != "" {
		w.Header().Set("Subscription-UserInfo", userInfo)
	}
	w.Header().Set("X-Converted-Nodes", strconv.Itoa(rep.ExportedNodes))
	w.Header().Set("X-Skipped-Nodes", strconv.Itoa(rep.SkippedNodes))
	w.Header().Set("X-Degraded-Params", strconv.Itoa(rep.DegradedParams))
	if badLines > 0 {
		w.Header().Set("X-Bad-Lines", strconv.Itoa(badLines))
	}
	w.Header().Set("Cache-Control", "no-store")

	w.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = io.WriteString(w, out)
	}
}

func upstreamUserAgent(clientUA string) string {
	lower := strings.ToLower(clientUA)
	// Surge / Shadowrocket UAs often receive legacy airport templates that omit VLESS/AnyTLS or Subscription-UserInfo.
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
	var ascii strings.Builder
	for _, r := range filename {
		if r >= 32 && r < 127 && r != '"' && r != '\\' {
			ascii.WriteRune(r)
		} else {
			ascii.WriteByte('_')
		}
	}
	asciiName := ascii.String()
	if strings.TrimSpace(asciiName) == "" {
		asciiName = "subscription"
	}
	const hex = "0123456789ABCDEF"
	var enc strings.Builder
	for i := 0; i < len(filename); i++ {
		b := filename[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("-_.~", b) >= 0 {
			enc.WriteByte(b)
		} else {
			enc.WriteByte('%')
			enc.WriteByte(hex[b>>4])
			enc.WriteByte(hex[b&15])
		}
	}
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, enc.String())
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
	if logMgr == nil {
		return
	}
	base := []any{"request_id", RequestIDFromContext(r.Context())}
	base = append(base, attrs...)
	logMgr.Logger().Warn(msg, base...)
}

func writeConvertError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
}
