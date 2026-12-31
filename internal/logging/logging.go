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
	DefaultMaxSizeBytes = 20 * 1024 * 1024 // 20 MB per log file
	DefaultMaxBackups   = 5
	DefaultMaxAge       = 14 * 24 * time.Hour
	activeLogFilename   = "subconverter.log"
)

// Options configures the rotating file logger.
type Options struct {
	Dir          string
	Level        string
	MaxSizeBytes int64
	MaxBackups   int
	MaxAge       time.Duration
	AlsoStderr   bool
}

// Manager owns the structured slog.Logger, dynamic level, and rotating file handle.
type Manager struct {
	logger   *slog.Logger
	levelVar *slog.LevelVar
	writer   *RotatingFileWriter
	dir      string
}

// New initializes logging into opts.Dir. Fails fast if directory/file cannot be opened.
func New(opts Options) (*Manager, error) {
	if strings.TrimSpace(opts.Dir) == "" {
		opts.Dir = "./logs"
	}
	if opts.MaxSizeBytes <= 0 {
		opts.MaxSizeBytes = DefaultMaxSizeBytes
	}
	if opts.MaxBackups <= 0 {
		opts.MaxBackups = DefaultMaxBackups
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}

	rw, err := NewRotatingFileWriter(opts.Dir, activeLogFilename, opts.MaxSizeBytes, opts.MaxBackups, opts.MaxAge)
	if err != nil {
		return nil, err
	}

	levelVar := new(slog.LevelVar)
	lvl, err := parseLevel(opts.Level)
	if err != nil {
		_ = rw.Close()
		return nil, err
	}
	levelVar.Set(lvl)

	var out io.Writer = rw
	if opts.AlsoStderr {
		out = io.MultiWriter(rw, os.Stderr)
	}

	handler := slog.NewJSONHandler(out, &slog.HandlerOptions{
		Level: levelVar,
	})

	return &Manager{
		logger:   slog.New(handler),
		levelVar: levelVar,
		writer:   rw,
		dir:      opts.Dir,
	}, nil
}

// Logger returns the structured slog.Logger.
func (m *Manager) Logger() *slog.Logger {
	return m.logger
}

// SetLevel dynamically updates the active log level.
func (m *Manager) SetLevel(level string) error {
	lvl, err := parseLevel(level)
	if err != nil {
		return err
	}
	m.levelVar.Set(lvl)
	return nil
}

// Close flushes and closes the underlying log file handle.
func (m *Manager) Close() error {
	if m == nil || m.writer == nil {
		return nil
	}
	return m.writer.Close()
}

// ReadRecentLines reads up to limit most-recent sanitized log lines from the active log file.
func (m *Manager) ReadRecentLines(limit int, levelFilter string) ([]string, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	levelFilter = strings.ToUpper(strings.TrimSpace(levelFilter))

	if m.writer != nil {
		m.writer.mu.Lock()
		defer m.writer.mu.Unlock()
	}

	path := filepath.Join(m.dir, activeLogFilename)
	f, err := os.Open(path)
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
	const maxReadBytes int64 = 512 * 1024
	size := info.Size()
	offset := int64(0)
	if size > maxReadBytes {
		offset = size - maxReadBytes
	}
	buf := make([]byte, size-offset)
	n, err := f.ReadAt(buf, offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	content := string(buf[:n])
	if offset > 0 {
		if idx := strings.IndexByte(content, '\n'); idx >= 0 {
			content = content[idx+1:]
		}
	}

	rawLines := strings.Split(content, "\n")
	filtered := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if levelFilter != "" && !matchesJSONLevel(line, levelFilter) {
			continue
		}
		filtered = append(filtered, line)
	}

	if len(filtered) > limit {
		filtered = filtered[len(filtered)-limit:]
	}
	return filtered, nil
}

func matchesJSONLevel(line, want string) bool {
	var entry struct {
		Level string `json:"level"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return false
	}
	return strings.EqualFold(entry.Level, want)
}

// RedactURL strips path/query/userinfo and returns "scheme://host#<sha256[:8]>".
func RedactURL(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	shortHash := hex.EncodeToString(sum[:4])

	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "invalid-url#" + shortHash
	}
	return fmt.Sprintf("%s://%s#%s", strings.ToLower(u.Scheme), u.Host, shortHash)
}

// SanitizeLogValue strips control chars/newlines and truncates to maxLen runes.
func SanitizeLogValue(s string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 128
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxLen {
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		count++
	}
	return strings.TrimSpace(b.String())
}

func parseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q", s)
	}
}

// RotatingFileWriter implements a Windows-safe size/count/age rotating io.WriteCloser.
type RotatingFileWriter struct {
	mu           sync.Mutex
	dir          string
	filename     string
	maxSizeBytes int64
	maxBackups   int
	maxAge       time.Duration

	file        *os.File
	currentSize int64
	warnOnce    sync.Once
}

// NewRotatingFileWriter creates the directory and opens the log file in append mode.
func NewRotatingFileWriter(dir, filename string, maxSizeBytes int64, maxBackups int, maxAge time.Duration) (*RotatingFileWriter, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create log dir %q: %w", dir, err)
	}
	w := &RotatingFileWriter{
		dir:          dir,
		filename:     filename,
		maxSizeBytes: maxSizeBytes,
		maxBackups:   maxBackups,
		maxAge:       maxAge,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *RotatingFileWriter) openLocked() error {
	path := filepath.Join(w.dir, w.filename)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("open log file %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.file = f
	w.currentSize = info.Size()
	return nil
}

// Write appends p and rotates before exceeding maxSizeBytes.
// Write failures warn once on stderr and do not propagate errors to callers.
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
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	src := filepath.Join(w.dir, w.filename)
	ext := filepath.Ext(w.filename)
	base := strings.TrimSuffix(w.filename, ext)
	stamp := time.Now().UTC().Format("20060102-150405.000")
	dst := filepath.Join(w.dir, fmt.Sprintf("%s-%s%s", base, stamp, ext))

	if err := os.Rename(src, dst); err != nil && !os.IsNotExist(err) {
		// Reopen original file so logging can continue.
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
	prefix := base + "-"
	type backup struct {
		path    string
		modTime time.Time
	}
	var backups []backup
	now := time.Now()

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ext) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		full := filepath.Join(w.dir, name)
		if w.maxAge > 0 && now.Sub(info.ModTime()) > w.maxAge {
			_ = os.Remove(full)
			continue
		}
		backups = append(backups, backup{path: full, modTime: info.ModTime()})
	}

	if len(backups) <= w.maxBackups {
		return
	}
	sort.Slice(backups, func(i, j int) bool {
		return backups[i].modTime.After(backups[j].modTime)
	})
	for _, old := range backups[w.maxBackups:] {
		_ = os.Remove(old.path)
	}
}

func (w *RotatingFileWriter) warnWriteError(err error) {
	w.warnOnce.Do(func() {
		fmt.Fprintf(os.Stderr, "[subconverter] warning: disk log write failed (continuing in-memory): %v\n", err)
	})
}

// Close closes the active log file handle.
func (w *RotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
