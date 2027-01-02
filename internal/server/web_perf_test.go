package server

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"subconverter/internal/emit"
)

func TestServeIndexGzipAndConditionalETag(t *testing.T) {
	// 1. Gzipped response
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rec := httptest.NewRecorder()
	serveIndex(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("expected Content-Encoding=gzip, got %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("expected Cache-Control=no-cache, got %q", got)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected non-empty ETag")
	}
	if rec.Body.Len() >= len(indexHTML)/3 {
		t.Fatalf("expected strong gzip compression: gzip=%d raw=%d", rec.Body.Len(), len(indexHTML))
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	plain, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("gunzip failed: %v", err)
	}
	if string(plain) != string(indexHTML) {
		t.Fatalf("gunzipped HTML mismatch: got %d bytes, want %d", len(plain), len(indexHTML))
	}

	// 2. Conditional 304 Not Modified
	req304 := httptest.NewRequest(http.MethodGet, "/", nil)
	req304.Header.Set("Accept-Encoding", "gzip")
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	serveIndex(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", rec304.Code)
	}
	if rec304.Body.Len() != 0 {
		t.Fatalf("expected empty 304 body, got %d bytes", rec304.Body.Len())
	}

	// 3. Respects gzip;q=0
	reqNoGz := httptest.NewRequest(http.MethodGet, "/", nil)
	reqNoGz.Header.Set("Accept-Encoding", "gzip;q=0, identity")
	recNoGz := httptest.NewRecorder()
	serveIndex(recNoGz, reqNoGz)
	if recNoGz.Code != http.StatusOK || recNoGz.Header().Get("Content-Encoding") != "" {
		t.Fatalf("expected plain response for gzip;q=0, got code=%d enc=%q", recNoGz.Code, recNoGz.Header().Get("Content-Encoding"))
	}
}

func TestServeTemplateModulesCachedGzipAnd304(t *testing.T) {
	if err := emit.InitTemplateStore("", "balanced"); err != nil {
		t.Fatalf("InitTemplateStore failed: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/templates/modules?target=mihomo&name=balanced", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	serveTemplateModules(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip encoding, got %q", rec.Header().Get("Content-Encoding"))
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag on /api/templates/modules")
	}

	req304 := httptest.NewRequest(http.MethodGet, "/api/templates/modules?target=mihomo&name=balanced", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	serveTemplateModules(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", rec304.Code)
	}

	// Ensure returned cloned slice mutations do not corrupt cached modules.
	m1, err := emit.ExtractTemplateModules("mihomo", "balanced")
	if err != nil {
		t.Fatal(err)
	}
	if len(m1.Groups) > 0 {
		orig := m1.Groups[0].Name
		m1.Groups[0].Name = "MUTATED"
		m2, err := emit.ExtractTemplateModules("mihomo", "balanced")
		if err != nil {
			t.Fatal(err)
		}
		if m2.Groups[0].Name != orig || strings.Contains(m2.Groups[0].Name, "MUTATED") {
			t.Fatalf("cached template modules mutated across callers: got %q want %q", m2.Groups[0].Name, orig)
		}
	}
}

func BenchmarkServeIndexGzip(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		serveIndex(rec, req)
	}
}

func BenchmarkServeIndex304(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-None-Match", indexHTMLETag)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		serveIndex(rec, req)
	}
}

func BenchmarkServeTemplateModulesCachedGzip(b *testing.B) {
	_ = emit.InitTemplateStore("", "balanced")
	req := httptest.NewRequest(http.MethodGet, "/api/templates/modules?target=mihomo&name=balanced", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		serveTemplateModules(rec, req)
	}
}
