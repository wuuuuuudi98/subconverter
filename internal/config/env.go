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

const DefaultAddr = ":8080"
const DefaultLogDir = "./logs"
const DefaultLogLevel = "info"
const DefaultAllowGetFetch = true
const DefaultAllowPrivateFetch = false
const DefaultMaxBodyMB = 20
const DefaultFetchTimeoutSec = 15
const DefaultAdminEnabled = true
const DefaultAdminPath = "/admin"
const DefaultAdminUser = "admin"
const DefaultAdminSessionTTL = 12 * time.Hour
const DefaultTemplateDir = "./templates"
const DefaultTemplateName = "balanced"

type Config struct {
	EnvFile           string        `json:"env_file"`
	EnvFileLoaded     bool          `json:"env_file_loaded"`
	Addr              string        `json:"addr"`
	LogDir            string        `json:"log_dir"`
	LogLevel          string        `json:"log_level"`
	TemplateDir       string        `json:"template_dir"`
	DefaultTemplate   string        `json:"default_template"`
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

type RuntimePatch struct {
	LogLevel        *string `json:"log_level,omitempty"`
	AllowGetFetch   *bool   `json:"allow_get_fetch,omitempty"`
	MaxBodyMB       *int    `json:"max_body_mb,omitempty"`
	FetchTimeoutSec *int    `json:"fetch_timeout_sec,omitempty"`
}

type Overrides struct{ EnvFile, Addr, LogDir, LogLevel, TemplateDir string }

type Manager struct {
	mu                  sync.RWMutex
	envWriteMu          sync.Mutex
	cfg                 Config
	overrides           Overrides
	adminPassword       string
	adminPathNoticeDone bool
	onLogLevelChange    func(level string) error
}

func orStr(v, def string) string {
	if v = strings.TrimSpace(v); v == "" {
		return def
	}
	return v
}
func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
func setEnvBool(get func(string, string) string, key string, dst *bool) error {
	raw := get(key, "")
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	*dst = v
	return nil
}
func setEnvInt(get func(string, string) string, key string, lo, hi int, dst *int) error {
	raw := get(key, "")
	if raw == "" {
		return nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < lo || v > hi {
		return fmt.Errorf("invalid %s %q (must be %d..%d)", key, raw, lo, hi)
	}
	*dst = v
	return nil
}
func setPatchInt(p *int, name string, lo, hi int, dst *int) error {
	if p == nil {
		return nil
	}
	if *p < lo || *p > hi {
		return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
	}
	*dst = *p
	return nil
}
func Load(ov Overrides) (*Manager, string, error) {
	ov.EnvFile = orStr(ov.EnvFile, orStr(os.Getenv("SUBCONVERTER_ENV_FILE"), ".env"))
	cfg, pathFixed, err := buildConfig(ov)
	if err != nil {
		return nil, "", err
	}
	var pw string
	if cfg.AdminEnabled {
		if pw, err = GenerateRandomPassword(24); err != nil {
			return nil, "", fmt.Errorf("generate runtime admin password: %w", err)
		}
	}
	return &Manager{cfg: cfg, overrides: ov, adminPassword: pw, adminPathNoticeDone: pathFixed}, pw, nil
}
func (m *Manager) SetLogLevelHook(fn func(level string) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onLogLevelChange = fn
}
func (m *Manager) Snapshot() Config      { m.mu.RLock(); defer m.mu.RUnlock(); return m.cfg }
func (m *Manager) AdminPassword() string { m.mu.RLock(); defer m.mu.RUnlock(); return m.adminPassword }
func (m *Manager) MaxBodyBytes() int64   { return int64(m.Snapshot().MaxBodyMB) << 20 }
func (m *Manager) FetchTimeout() time.Duration {
	return time.Duration(m.Snapshot().FetchTimeoutSec) * time.Second
}
func (m *Manager) UpdateRuntime(patch RuntimePatch) (Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.cfg
	if patch.LogLevel != nil {
		lvl := strings.ToLower(strings.TrimSpace(*patch.LogLevel))
		if !isValidLogLevel(lvl) {
			return Config{}, fmt.Errorf("invalid log_level %q (allowed: debug, info, warn, error)", lvl)
		}
		next.LogLevel = lvl
	}
	if patch.AllowGetFetch != nil {
		next.AllowGetFetch = *patch.AllowGetFetch
	}
	if err := firstErr(setPatchInt(patch.MaxBodyMB, "max_body_mb", 1, 100, &next.MaxBodyMB), setPatchInt(patch.FetchTimeoutSec, "fetch_timeout_sec", 1, 120, &next.FetchTimeoutSec)); err != nil {
		return Config{}, err
	}
	return m.commitLocked(next)
}
func (m *Manager) commitLocked(next Config) (Config, error) {
	if next.LogLevel != m.cfg.LogLevel && m.onLogLevelChange != nil {
		if err := m.onLogLevelChange(next.LogLevel); err != nil {
			return Config{}, err
		}
	}
	m.cfg = next
	return next, nil
}
func (m *Manager) ReloadEnv() (Config, error) {
	return m.ReloadEnvWithHooks(nil, nil)
}
func (m *Manager) ReloadEnvWithHooks(prepare func(Config) error, commit func()) (Config, error) {
	m.envWriteMu.Lock()
	defer m.envWriteMu.Unlock()
	m.mu.RLock()
	ov := m.overrides
	m.mu.RUnlock()
	fresh, _, err := buildConfig(ov)
	if err != nil {
		return Config{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.cfg
	fresh.Addr, fresh.LogDir, fresh.TemplateDir, fresh.AdminEnabled, fresh.AdminPath = prev.Addr, prev.LogDir, prev.TemplateDir, prev.AdminEnabled, prev.AdminPath
	if prepare != nil {
		if err := prepare(fresh); err != nil {
			return Config{}, err
		}
	}
	updated, err := m.commitLocked(fresh)
	if err != nil {
		return Config{}, err
	}
	if commit != nil {
		commit()
	}
	return updated, nil
}
func (m *Manager) UpdateDefaultTemplate(name string) (Config, bool) {
	m.envWriteMu.Lock()
	defer m.envWriteMu.Unlock()
	m.mu.Lock()
	m.cfg.DefaultTemplate = name
	snap, envFile := m.cfg, m.overrides.EnvFile
	m.mu.Unlock()
	ok := UpsertEnvValue(envFile, "SUBCONVERTER_DEFAULT_TEMPLATE", name) == nil
	return snap, ok
}
func GenerateRandomPassword(length int) (string, error) {
	if length < 16 {
		length = 24
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	maxN := big.NewInt(int64(len(alphabet)))
	b := make([]byte, length)
	for i := range b {
		n, err := rand.Int(rand.Reader, maxN)
		if err != nil {
			return "", err
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b), nil
}
func parseEnvLine(line string) (string, string, bool) {
	line = strings.TrimPrefix(strings.TrimSpace(line), "\uFEFF")
	line = strings.TrimPrefix(line, "export ")
	idx := strings.IndexByte(line, '=')
	if line == "" || strings.HasPrefix(line, "#") || idx <= 0 {
		return "", "", false
	}
	key, val := strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	} else if h := strings.Index(val, " #"); h >= 0 {
		val = strings.TrimSpace(val[:h])
	}
	return key, val, key != ""
}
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
	for scanner.Scan() {
		if k, v, ok := parseEnvLine(scanner.Text()); ok {
			values[k] = v
		}
	}
	err = scanner.Err()
	return values, err == nil, err
}
func buildConfig(ov Overrides) (Config, bool, error) {
	fileVals, loaded, err := ParseEnvFile(ov.EnvFile)
	if err != nil {
		return Config{}, false, fmt.Errorf("read env file %q: %w", ov.EnvFile, err)
	}
	get := func(key, def string) string { return orStr(os.Getenv(key), orStr(fileVals[key], def)) }
	rawPath := get(adminPathKey, "")
	pathFixed := rawPath != ""
	if !pathFixed {
		rawPath = generateRandomAdminPath()
	}
	adminPath, err := ValidateAdminPath(rawPath)
	if err != nil {
		return Config{}, false, err
	}
	cfg := Config{
		EnvFile: ov.EnvFile, EnvFileLoaded: loaded, LastReloadedAt: time.Now().UTC(),
		Addr: orStr(ov.Addr, get("SUBCONVERTER_ADDR", DefaultAddr)), LogDir: orStr(ov.LogDir, get("SUBCONVERTER_LOG_DIR", DefaultLogDir)),
		LogLevel:        strings.ToLower(orStr(ov.LogLevel, get("SUBCONVERTER_LOG_LEVEL", DefaultLogLevel))),
		TemplateDir:     orStr(ov.TemplateDir, get("SUBCONVERTER_TEMPLATE_DIR", DefaultTemplateDir)),
		DefaultTemplate: strings.ToLower(get("SUBCONVERTER_DEFAULT_TEMPLATE", DefaultTemplateName)),
		AllowGetFetch:   DefaultAllowGetFetch, MaxBodyMB: DefaultMaxBodyMB, FetchTimeoutSec: DefaultFetchTimeoutSec,
		AdminEnabled: DefaultAdminEnabled, AdminPath: adminPath, AdminUser: get("SUBCONVERTER_ADMIN_USER", DefaultAdminUser),
	}
	if !isValidLogLevel(cfg.LogLevel) {
		return Config{}, false, fmt.Errorf("invalid SUBCONVERTER_LOG_LEVEL %q", cfg.LogLevel)
	}
	ttlVal, ttlErr := parseTTL(get("SUBCONVERTER_ADMIN_SESSION_TTL", ""), DefaultAdminSessionTTL)
	err = firstErr(
		setEnvBool(get, "SUBCONVERTER_ALLOW_GET_FETCH", &cfg.AllowGetFetch),
		setEnvBool(get, "SUBCONVERTER_ALLOW_PRIVATE_FETCH", &cfg.AllowPrivateFetch),
		setEnvInt(get, "SUBCONVERTER_MAX_BODY_MB", 1, 100, &cfg.MaxBodyMB),
		setEnvInt(get, "SUBCONVERTER_FETCH_TIMEOUT_SEC", 1, 120, &cfg.FetchTimeoutSec),
		setEnvBool(get, "SUBCONVERTER_ADMIN_ENABLED", &cfg.AdminEnabled),
		ttlErr,
	)
	if err != nil {
		return Config{}, false, err
	}
	cfg.AdminSessionTTL, cfg.AdminSessionStr = ttlVal, ttlVal.String()
	return cfg, pathFixed, nil
}
func isValidLogLevel(lvl string) bool {
	return map[string]bool{"debug": true, "info": true, "warn": true, "error": true}[lvl]
}
func parseTTL(raw string, def time.Duration) (time.Duration, error) {
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Minute || d > 7*24*time.Hour {
		return 0, fmt.Errorf("invalid SUBCONVERTER_ADMIN_SESSION_TTL %q (must be 1m..168h)", raw)
	}
	return d, nil
}
