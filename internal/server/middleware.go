package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"

	"subconverter/internal/logging"
)

func sanitizeLogPath(p string) string {
	if strings.HasPrefix(p, "/p/") {
		return "/p/<redacted>"
	}
	return logging.SanitizeLogValue(p, 128)
}

type contextKey int

const requestIDKey contextKey = 0

func RequestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}
func withMiddleware(next http.Handler, logMgr *logging.Manager) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 16)
		reqID := "req-fallback"
		if _, err := rand.Read(b); err == nil {
			reqID = hex.EncodeToString(b)
		}
		setHeaderMap(w.Header(), map[string]string{"X-Request-Id": reqID, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
		rw := &statusWriter{ResponseWriter: w}
		defer func() {
			if rec := recover(); rec != nil {
				if logMgr != nil {
					logMgr.Logger().Error("panic recovered", "request_id", reqID, "method", r.Method, "path", sanitizeLogPath(r.URL.Path), "panic", logging.SanitizeLogValue(fmt.Sprint(rec), 256), "stack", string(debug.Stack()))
				}
				if !rw.wrote {
					writeConvertError(rw, r, http.StatusInternalServerError, "internal server error")
				}
			}
		}()
		next.ServeHTTP(rw, r.WithContext(context.WithValue(r.Context(), requestIDKey, reqID)))
	})
}

type statusWriter struct {
	http.ResponseWriter
	wrote bool
}

func (s *statusWriter) WriteHeader(code int)        { s.wrote = true; s.ResponseWriter.WriteHeader(code) }
func (s *statusWriter) Write(p []byte) (int, error) { s.wrote = true; return s.ResponseWriter.Write(p) }
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func setHeaderMap(h http.Header, kv map[string]string) {
	for k, v := range kv {
		h.Set(k, v)
	}
}
