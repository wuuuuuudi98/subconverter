package logging

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedactURL(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		prefix string
	}{
		{
			name:   "strips userinfo path and query",
			raw:    "https://user:supersecret@example.com:8443/sub/token123?token=abcdef&key=xyz",
			prefix: "https://example.com:8443#",
		},
		{
			name:   "subscription http url",
			raw:    "http://sub.example.com/link/s3cr3ttoken?clash=1",
			prefix: "http://sub.example.com#",
		},
		{
			name:   "uppercase scheme lowercased",
			raw:    "HTTPS://example.com:443/path",
			prefix: "https://example.com:443#",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactURL(tc.raw)
			if !strings.HasPrefix(got, tc.prefix) {
				t.Errorf("RedactURL(%q) = %q, want prefix %q", tc.raw, got, tc.prefix)
			}
			hashPart := got[len(tc.prefix):]
			if len(hashPart) != 8 {
				t.Errorf("hash length = %d, want 8 in %q", len(hashPart), got)
			} else if _, err := hex.DecodeString(hashPart); err != nil {
				t.Errorf("hash %q is not hex: %v", hashPart, err)
			}
			for _, leaked := range []string{"supersecret", "token123", "abcdef", "s3cr3ttoken"} {
				if strings.Contains(got, leaked) {
					t.Errorf("RedactURL leaked %q: %q", leaked, got)
				}
			}
		})
	}

	t.Run("invalid URL fallback", func(t *testing.T) {
		got := RedactURL("://bad-url")
		if !strings.HasPrefix(got, "invalid-url#") || len(strings.TrimPrefix(got, "invalid-url#")) != 8 {
			t.Errorf("invalid URL redact = %q", got)
		}
	})
}

func TestSanitizeLogValue(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		maxLen int
		want   string
	}{
		{"newlines and tabs replaced with spaces", "hello\nworld\r\n\tfoo", 100, "hello world   foo"},
		{"control and DEL chars removed", "\x00\x01abc\x7fdef\x1b[0m", 100, "abc def [0m"},
		{"truncates by runes", "你好世界abcdef", 4, "你好世界"},
		{"trims leading and trailing spaces after sanitize", "\n\r  hi  \n", 100, "hi"},
		{"zero maxLen defaults to 128", strings.Repeat("x", 200), 0, strings.Repeat("x", 128)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeLogValue(tc.in, tc.maxLen); got != tc.want {
				t.Errorf("SanitizeLogValue(%q, %d) = %q, want %q", tc.in, tc.maxLen, got, tc.want)
			}
		})
	}
}

func TestRotatingFileWriter(t *testing.T) {
	dir := t.TempDir()
	const maxSize = 80
	w, err := NewRotatingFileWriter(dir, "subconverter.log", maxSize, 2, time.Hour)
	if err != nil {
		t.Fatalf("NewRotatingFileWriter: %v", err)
	}

	for i := 0; i < 12; i++ {
		payload := strings.Repeat(fmt.Sprintf("%02d", i), 30) + "\n" // 25 bytes per write
		n, err := w.Write([]byte(payload))
		if err != nil || n != len(payload) {
			t.Fatalf("Write #%d: n=%d err=%v", i, n, err)
		}
		time.Sleep(20 * time.Millisecond) // distinct backup timestamps and modtimes
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("second Close should be nil, got %v", err)
	}

	// On Windows, removing the file succeeds only if the handle is fully released.
	activePath := filepath.Join(dir, "subconverter.log")
	if _, err := os.Stat(activePath); err != nil {
		t.Fatalf("active log missing after close: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	backupCount := 0
	totalFiles := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "subconverter-") && strings.HasSuffix(e.Name(), ".log") {
			backupCount++
		}
		if strings.HasSuffix(e.Name(), ".log") {
			totalFiles++
		}
	}
	if backupCount == 0 {
		t.Errorf("expected rotation backups, found none (entries=%v)", entries)
	}
	if backupCount > 2 {
		t.Errorf("backups not pruned to maxBackups=2: found %d (%v)", backupCount, entries)
	}
	if totalFiles != backupCount+1 {
		t.Errorf("unexpected extra .log files: %v", entries)
	}

	// Verify handle can be reopened or removed cleanly after Close.
	if err := os.Remove(activePath); err != nil {
		t.Errorf("os.Remove after Close failed (handle not released on Windows): %v", err)
	}
}

func TestRotatingFileWriterReopenAfterClose(t *testing.T) {
	dir := t.TempDir()
	w, err := NewRotatingFileWriter(dir, "subconverter.log", 1024, 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("before-close\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Write after Close reopens the file lazily.
	if _, err := w.Write([]byte("after-close\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "subconverter.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "before-close\nafter-close\n" {
		t.Errorf("content = %q", string(data))
	}
}

func TestReadRecentLines(t *testing.T) {
	dir := t.TempDir()
	m, err := New(Options{Dir: dir, Level: "info", MaxSizeBytes: 1024 * 1024, MaxBackups: 2})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer m.Close()

	m.Logger().Debug("debug-hidden")
	m.Logger().Info("info-1")
	m.Logger().Warn("warn-1")
	m.Logger().Error("error-1")
	m.Logger().Info("info-2")

	all, err := m.ReadRecentLines(100, "")
	if err != nil {
		t.Fatalf("ReadRecentLines: %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("expected 4 lines (info+warn+error), got %d: %v", len(all), all)
	}
	for _, line := range all {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Errorf("line not valid JSON: %q (%v)", line, err)
		}
	}

	warnLines, err := m.ReadRecentLines(100, "warn")
	if err != nil || len(warnLines) != 1 || !strings.Contains(warnLines[0], "warn-1") {
		t.Errorf("level filter warn = %v err=%v, want 1 warn-1 line", warnLines, err)
	}

	upperErrLines, err := m.ReadRecentLines(100, "ERROR")
	if err != nil || len(upperErrLines) != 1 || !strings.Contains(upperErrLines[0], "error-1") {
		t.Errorf("level filter ERROR = %v err=%v, want 1 error-1 line", upperErrLines, err)
	}

	limited, err := m.ReadRecentLines(2, "")
	if err != nil || len(limited) != 2 || !strings.Contains(limited[0], "error-1") || !strings.Contains(limited[1], "info-2") {
		t.Errorf("limit=2 = %v err=%v, want last 2 [error-1, info-2]", limited, err)
	}
}

func TestReadRecentLinesMissingFile(t *testing.T) {
	m := &Manager{dir: t.TempDir()}
	lines, err := m.ReadRecentLines(10, "")
	if err != nil || len(lines) != 0 {
		t.Errorf("expected empty slice and nil err for missing log file, got %v %v", lines, err)
	}
}
