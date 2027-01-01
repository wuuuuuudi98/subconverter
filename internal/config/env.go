package config

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultAddr              = ":8080"
	DefaultLogDir            = "./logs"
	DefaultLogLevel          = "info"
	DefaultAllowGetFetch     = true
	DefaultAllowPrivateFetch = false
	DefaultMaxBodyMB         = 20
	DefaultFetchTimeoutSec   = 15
	DefaultAdminEnabled      = true
	DefaultAdminPath         = "/admin"
	DefaultAdminUser         = "admin"
	DefaultAdminSessionTTL   = 12 * time.Hour
)

// Config holds effective runtime settings. It never contains secrets in JSON snapshots.
type Config struct {
	EnvFile           string        `json:"env_file"`
	EnvFileLoaded     bool          `json:"env_file_loaded"`
	Addr              string        `json:"addr"`
	LogDir            string        `json:"log_dir"`
	LogLevel          string        `json:"log_level"`
	AllowGetFetch     bool          `json:"allow_get_fetch"`
	AllowPrivateFetch bool          `json:"allow_private_fetch"`
	MaxBodyMB         int           `json:"max_body_mb"`
	FetchTimeoutSec   int           `json:"fetch_timeout_sec"`
	AdminEnabled      bool          `json:"admin_enabled"`
	AdminPath         string        `json:"admin_path"`
	AdminUser         string        `json:"admin_user"`
	AdminSessionTTL   time.Duration `json:"-"`
	AdminSessionStr   string        `json:"admin_session_ttl"`
	LastReloadedAt    time.Time     `json:"last_reloaded_at"`
}

// RuntimePatch defines fields that can be updated live in memory via Admin.
type RuntimePatch struct {
	LogLevel        *string `json:"log_level,omitempty"`
	AllowGetFetch   *bool   `json:"allow_get_fetch,omitempty"`
	MaxBodyMB       *int    `json:"max_body_mb,omitempty"`
	FetchTimeoutSec *int    `json:"fetch_timeout_sec,omitempty"`
}

// Overrides carries explicit CLI flag overrides (highest precedence).
type Overrides struct {
	EnvFile  string
	Addr     string
	LogDir   string
	LogLevel string
}

// Manager provides concurrency-safe access to effective configuration and runtime password.
type Manager struct {
	mu                  sync.RWMutex
	cfg                 Config
	overrides           Overrides
	adminPassword       string
	adminPathNoticeDone bool
	envWriteMu          sync.Mutex
	onLogLevelChange    func(level string) error
}

// Load initializes Manager from defaults -> .env file -> OS env -> CLI overrides.
// When AdminEnabled is true, a cryptographically random password is generated at runtime.
func Load(ov Overrides) (*Manager, string, error) {
	envFile := strings.TrimSpace(ov.EnvFile)
	if envFile == "" {
		if fromEnv := strings.TrimSpace(os.Getenv("SUBCONVERTER_ENV_FILE")); fromEnv != "" {
			envFile = fromEnv
		} else {
			envFile = ".env"
		}
	}
	ov.EnvFile = envFile

	cfg, err := buildConfig(ov)
	if err != nil {
		return nil, "", err
	}

	var generatedPassword string
	if cfg.AdminEnabled {
		generatedPassword, err = GenerateRandomPassword(24)
		if err != nil {
			return nil, "", fmt.Errorf("generate runtime admin password: %w", err)
		}
	}

	adminPathAlreadyFixed := strings.TrimSpace(os.Getenv("SUBCONVERTER_ADMIN_PATH")) != ""
	if !adminPathAlreadyFixed {
		if vals, loaded, err := ParseEnvFile(envFile); err == nil && loaded && strings.TrimSpace(vals["SUBCONVERTER_ADMIN_PATH"]) != "" {
			adminPathAlreadyFixed = true
		}
	}
	m := &Manager{
		cfg:                 cfg,
		overrides:           ov,
		adminPassword:       generatedPassword,
		adminPathNoticeDone: adminPathAlreadyFixed,
	}
	return m, generatedPassword, nil
}

// SetLogLevelHook registers a callback invoked when log level changes via reload or admin update.
func (m *Manager) SetLogLevelHook(fn func(level string) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onLogLevelChange = fn
}

// Snapshot returns a safe copy of current effective configuration.
func (m *Manager) Snapshot() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// AdminPassword returns the current in-memory runtime admin password.
func (m *Manager) AdminPassword() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.adminPassword
}

// MaxBodyBytes returns the configured request/fetch size cap in bytes.
func (m *Manager) MaxBodyBytes() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return int64(m.cfg.MaxBodyMB) * 1024 * 1024
}

// FetchTimeout returns the upstream fetch timeout duration.
func (m *Manager) FetchTimeout() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return time.Duration(m.cfg.FetchTimeoutSec) * time.Second
}

// UpdateRuntime applies validated in-memory runtime adjustments from Admin.
func (m *Manager) UpdateRuntime(patch RuntimePatch) (Config, error) {
	m.mu.Lock()
	next := m.cfg
	levelChanged := false

	if patch.LogLevel != nil {
		lvl := strings.ToLower(strings.TrimSpace(*patch.LogLevel))
		if !isValidLogLevel(lvl) {
			m.mu.Unlock()
			return Config{}, fmt.Errorf("invalid log_level %q (allowed: debug, info, warn, error)", lvl)
		}
		if lvl != next.LogLevel {
			next.LogLevel = lvl
			levelChanged = true
		}
	}
	if patch.AllowGetFetch != nil {
		next.AllowGetFetch = *patch.AllowGetFetch
	}
	if patch.MaxBodyMB != nil {
		if *patch.MaxBodyMB < 1 || *patch.MaxBodyMB > 100 {
			m.mu.Unlock()
			return Config{}, errors.New("max_body_mb must be between 1 and 100")
		}
		next.MaxBodyMB = *patch.MaxBodyMB
	}
	if patch.FetchTimeoutSec != nil {
		if *patch.FetchTimeoutSec < 1 || *patch.FetchTimeoutSec > 120 {
			m.mu.Unlock()
			return Config{}, errors.New("fetch_timeout_sec must be between 1 and 120")
		}
		next.FetchTimeoutSec = *patch.FetchTimeoutSec
	}

	hook := m.onLogLevelChange
	if levelChanged && hook != nil {
		if err := hook(next.LogLevel); err != nil {
			m.mu.Unlock()
			return Config{}, err
		}
	}

	m.cfg = next
	m.mu.Unlock()
	return next, nil
}

// ReloadEnv re-reads the .env file and refreshes hot-reloadable fields in memory.
// Addr, LogDir, and AdminEnabled stay bound for process lifetime; AdminPath (updated via
// UpdateAdminPath) and runtime AdminPassword are preserved across reloads.
func (m *Manager) ReloadEnv() (Config, error) {
	m.envWriteMu.Lock()
	m.mu.RLock()
	ov := m.overrides
	hook := m.onLogLevelChange
	m.mu.RUnlock()

	fresh, err := buildConfig(ov)
	m.envWriteMu.Unlock()
	if err != nil {
		return Config{}, err
	}

	m.mu.Lock()
	next := m.cfg
	levelChanged := next.LogLevel != fresh.LogLevel
	next.EnvFileLoaded = fresh.EnvFileLoaded
	next.LogLevel = fresh.LogLevel
	next.AllowGetFetch = fresh.AllowGetFetch
	next.AllowPrivateFetch = fresh.AllowPrivateFetch
	next.MaxBodyMB = fresh.MaxBodyMB
	next.FetchTimeoutSec = fresh.FetchTimeoutSec
	next.AdminUser = fresh.AdminUser
	next.AdminSessionTTL = fresh.AdminSessionTTL
	next.AdminSessionStr = fresh.AdminSessionStr
	next.LastReloadedAt = time.Now().UTC()

	// Preserve startup-bound / runtime-managed properties from the live locked state.
	next.Addr = m.cfg.Addr
	next.LogDir = m.cfg.LogDir
	next.AdminEnabled = m.cfg.AdminEnabled
	next.AdminPath = m.cfg.AdminPath

	if levelChanged && hook != nil {
		if err := hook(next.LogLevel); err != nil {
			m.mu.Unlock()
			return Config{}, err
		}
	}
	m.cfg = next
	m.mu.Unlock()
	return next, nil
}

// GenerateRandomPassword creates a cryptographically secure random password.
func GenerateRandomPassword(length int) (string, error) {
	if length < 16 {
		length = 24
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	max := big.NewInt(int64(len(alphabet)))
	b := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b), nil
}

// ParseEnvFile parses KEY=VALUE lines from an environment file without mutating OS env.
func ParseEnvFile(path string) (map[string]string, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, false, nil
		}
		return nil, false, err
	}
	defer f.Close()

	values := make(map[string]string)
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		} else if hashIdx := strings.Index(val, " #"); hashIdx >= 0 {
			val = strings.TrimSpace(val[:hashIdx])
		}
		if key != "" {
			values[key] = val
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, false, err
	}
	return values, true, nil
}

func buildConfig(ov Overrides) (Config, error) {
	fileVals, loaded, err := ParseEnvFile(ov.EnvFile)
	if err != nil {
		return Config{}, fmt.Errorf("read env file %q: %w", ov.EnvFile, err)
	}

	get := func(key, def string) string {
		if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		if v, ok := fileVals[key]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}

	cfg := Config{
		EnvFile:           ov.EnvFile,
		EnvFileLoaded:     loaded,
		Addr:              get("SUBCONVERTER_ADDR", DefaultAddr),
		LogDir:            get("SUBCONVERTER_LOG_DIR", DefaultLogDir),
		LogLevel:          strings.ToLower(get("SUBCONVERTER_LOG_LEVEL", DefaultLogLevel)),
		AllowGetFetch:     DefaultAllowGetFetch,
		AllowPrivateFetch: DefaultAllowPrivateFetch,
		MaxBodyMB:         DefaultMaxBodyMB,
		FetchTimeoutSec:   DefaultFetchTimeoutSec,
		AdminEnabled:      DefaultAdminEnabled,
		AdminPath:         get("SUBCONVERTER_ADMIN_PATH", generateRandomAdminPath()),
		AdminUser:         get("SUBCONVERTER_ADMIN_USER", DefaultAdminUser),
		AdminSessionTTL:   DefaultAdminSessionTTL,
		LastReloadedAt:    time.Now().UTC(),
	}

	if ov.Addr != "" {
		cfg.Addr = ov.Addr
	}
	if ov.LogDir != "" {
		cfg.LogDir = ov.LogDir
	}
	if ov.LogLevel != "" {
		cfg.LogLevel = strings.ToLower(strings.TrimSpace(ov.LogLevel))
	}

	if !isValidLogLevel(cfg.LogLevel) {
		return Config{}, fmt.Errorf("invalid SUBCONVERTER_LOG_LEVEL %q", cfg.LogLevel)
	}

	if raw := get("SUBCONVERTER_ALLOW_GET_FETCH", ""); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SUBCONVERTER_ALLOW_GET_FETCH %q: %w", raw, err)
		}
		cfg.AllowGetFetch = b
	}

	if raw := get("SUBCONVERTER_ALLOW_PRIVATE_FETCH", ""); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SUBCONVERTER_ALLOW_PRIVATE_FETCH %q: %w", raw, err)
		}
		cfg.AllowPrivateFetch = b
	}

	if raw := get("SUBCONVERTER_MAX_BODY_MB", ""); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			return Config{}, fmt.Errorf("invalid SUBCONVERTER_MAX_BODY_MB %q (must be 1..100)", raw)
		}
		cfg.MaxBodyMB = n
	}

	if raw := get("SUBCONVERTER_FETCH_TIMEOUT_SEC", ""); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 120 {
			return Config{}, fmt.Errorf("invalid SUBCONVERTER_FETCH_TIMEOUT_SEC %q (must be 1..120)", raw)
		}
		cfg.FetchTimeoutSec = n
	}

	if raw := get("SUBCONVERTER_ADMIN_ENABLED", ""); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid SUBCONVERTER_ADMIN_ENABLED %q: %w", raw, err)
		}
		cfg.AdminEnabled = b
	}

	cfg.AdminPath, err = ValidateAdminPath(cfg.AdminPath)
	if err != nil {
		return Config{}, err
	}

	if raw := get("SUBCONVERTER_ADMIN_SESSION_TTL", ""); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Minute || d > 7*24*time.Hour {
			return Config{}, fmt.Errorf("invalid SUBCONVERTER_ADMIN_SESSION_TTL %q (must be 1m..168h)", raw)
		}
		cfg.AdminSessionTTL = d
	}
	cfg.AdminSessionStr = cfg.AdminSessionTTL.String()

	return cfg, nil
}

func normalizeAdminPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return DefaultAdminPath
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

func isValidLogLevel(lvl string) bool {
	switch lvl {
	case "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}
