package logging

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxSizeBytes = 20 * 1024 * 1024
	DefaultMaxBackups   = 5
	DefaultMaxAge       = 14 * 24 * time.Hour
	activeLogFilename   = "subconverter.log"
)

type Options struct {
	Dir          string
	Level        string
	MaxSizeBytes int64
	MaxBackups   int
	MaxAge       time.Duration
	AlsoStderr   bool
}

type Manager struct {
	logger   *slog.Logger
	levelVar *slog.LevelVar
	writer   *RotatingFileWriter
	dir      string
}

func posDef[T ~int | ~int64](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}
func New(opts Options) (*Manager, error) {
	dir := strings.TrimSpace(opts.Dir)
	if dir == "" {
		dir = "./logs"
	}
	rw, err := NewRotatingFileWriter(dir, activeLogFilename,
		posDef(opts.MaxSizeBytes, DefaultMaxSizeBytes),
		posDef(opts.MaxBackups, DefaultMaxBackups), posDef(opts.MaxAge, DefaultMaxAge))
	if err != nil {
		return nil, err
	}
	lvl, err := parseLevel(opts.Level)
	if err != nil {
		_ = rw.Close()
		return nil, err
	}
	lv := new(slog.LevelVar)
	lv.Set(lvl)
	out := io.Writer(rw)
	if opts.AlsoStderr {
		out = io.MultiWriter(rw, os.Stderr)
	}
	return &Manager{slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: lv})), lv, rw, dir}, nil
}
func (m *Manager) Logger() *slog.Logger { return m.logger }
func (m *Manager) SetLevel(level string) error {
	lv, err := parseLevel(level)
	if err == nil {
		m.levelVar.Set(lv)
	}
	return err
}
func (m *Manager) Close() error {
	if m == nil || m.writer == nil {
		return nil
	}
	return m.writer.Close()
}
func (m *Manager) ReadRecentLines(limit int, levelFilter string) ([]string, error) {
	limit, levelFilter = min(posDef(limit, 100), 500), strings.ToUpper(strings.TrimSpace(levelFilter))
	if m.writer != nil {
		m.writer.mu.Lock()
		defer m.writer.mu.Unlock()
	}
	f, err := os.Open(filepath.Join(m.dir, activeLogFilename))
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	offset := max(int64(0), info.Size()-512*1024)
	buf := make([]byte, info.Size()-offset)
	n, err := f.ReadAt(buf, offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	content := string(buf[:n])
	if offset > 0 {
		content = content[strings.IndexByte(content, '\n')+1:]
	}
	lines := matchingLines(content, levelFilter)
	return lines[max(0, len(lines)-limit):], nil
}
func matchingLines(content, levelFilter string) []string {
	out := []string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		var e struct {
			Level string `json:"level"`
		}
		if line != "" && (levelFilter == "" || (json.Unmarshal([]byte(line), &e) == nil && strings.EqualFold(e.Level, levelFilter))) {
			out = append(out, line)
		}
	}
	return out
}
func RedactURL(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	hash := hex.EncodeToString(sum[:4])
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Scheme != "" && u.Host != "" {
		return fmt.Sprintf("%s://%s#%s", strings.ToLower(u.Scheme), u.Host, hash)
	}
	return "invalid-url#" + hash
}
func SanitizeLogValue(s string, maxLen int) string {
	maxLen = posDef(maxLen, 128)
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxLen {
			break
		}
		n++
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
func parseLevel(s string) (slog.Level, error) {
	m := map[string]slog.Level{"": slog.LevelInfo, "info": slog.LevelInfo, "debug": slog.LevelDebug, "warn": slog.LevelWarn, "warning": slog.LevelWarn, "error": slog.LevelError}
	lv, ok := m[strings.ToLower(strings.TrimSpace(s))]
	if !ok {
		return slog.LevelInfo, fmt.Errorf("invalid log level %q", s)
	}
	return lv, nil
}

type RotatingFileWriter struct {
	mu           sync.Mutex
	dir          string
	filename     string
	maxSizeBytes int64
	maxBackups   int
	maxAge       time.Duration
	file         *os.File
	currentSize  int64
	warnOnce     sync.Once
}

func NewRotatingFileWriter(dir, filename string, maxSizeBytes int64, maxBackups int, maxAge time.Duration) (*RotatingFileWriter, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create log dir %q: %w", dir, err)
	}
	w := &RotatingFileWriter{dir: dir, filename: filename, maxSizeBytes: maxSizeBytes, maxBackups: maxBackups, maxAge: maxAge}
	return w, w.openLocked()
}
func (w *RotatingFileWriter) openLocked() error {
	f, err := os.OpenFile(filepath.Join(w.dir, w.filename), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.file, w.currentSize = f, info.Size()
	return nil
}
func (w *RotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.openLocked(); err != nil {
			w.warnWriteError(err)
			return len(p), nil
		}
	}
	if w.currentSize > 0 && w.currentSize+int64(len(p)) > w.maxSizeBytes {
		if err := w.rotateLocked(); err != nil {
			w.warnWriteError(err)
		}
	}
	n, err := w.file.Write(p)
	if err != nil {
		w.warnWriteError(err)
		return len(p), nil
	}
	w.currentSize += int64(n)
	return n, nil
}
func (w *RotatingFileWriter) rotateLocked() error {
	_ = w.closeLocked()
	ext := filepath.Ext(w.filename)
	base := strings.TrimSuffix(w.filename, ext)
	dst := filepath.Join(w.dir, fmt.Sprintf("%s-%s%s", base, time.Now().UTC().Format("20060102-150405.000"), ext))
	if err := os.Rename(filepath.Join(w.dir, w.filename), dst); err != nil && !os.IsNotExist(err) {
		_ = w.openLocked()
		return err
	}
	w.pruneBackupsLocked(base, ext)
	return w.openLocked()
}
func (w *RotatingFileWriter) pruneBackupsLocked(base, ext string) {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return
	}
	var list []os.FileInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), base+"-") || !strings.HasSuffix(e.Name(), ext) {
			continue
		}
		if info, err := e.Info(); err == nil {
			if w.maxAge > 0 && time.Since(info.ModTime()) > w.maxAge {
				_ = os.Remove(filepath.Join(w.dir, e.Name()))
			} else {
				list = append(list, info)
			}
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ModTime().After(list[j].ModTime()) })
	for _, info := range list[min(max(w.maxBackups, 0), len(list)):] {
		_ = os.Remove(filepath.Join(w.dir, info.Name()))
	}
}
func (w *RotatingFileWriter) warnWriteError(err error) {
	w.warnOnce.Do(func() { fmt.Fprintf(os.Stderr, "[subconverter] warning: disk log write failed: %v\n", err) })
}
func (w *RotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closeLocked()
}
func (w *RotatingFileWriter) closeLocked() error {
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
