package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"strings"
)

func generateRandomAdminPath() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("generate random admin path: %v", err))
	}
	return "/a-" + hex.EncodeToString(b)
}

// ValidateAdminPath normalizes and checks an admin page path against reserved routes.
func ValidateAdminPath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("invalid SUBCONVERTER_ADMIN_PATH %q: must not be empty", raw)
	}
	p := normalizeAdminPath(raw)
	for i := 0; i < len(p); i++ {
		c := p[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' || c == '/'
		if !ok {
			return "", fmt.Errorf("invalid SUBCONVERTER_ADMIN_PATH %q: only unreserved URL path characters are allowed", p)
		}
	}
	if path.Clean(p) != p || strings.Contains(p, "..") ||
		p == "/" || p == "/api/convert" || p == "/healthz" || p == "/index.html" ||
		p == "/sub" || strings.HasPrefix(p, "/sub/") ||
		p == "/api/admin" || strings.HasPrefix(p, "/api/admin/") || p == "/api" || strings.HasPrefix(p, "/api/") {
		return "", fmt.Errorf("invalid SUBCONVERTER_ADMIN_PATH %q: non-canonical path or conflicts with reserved route", p)
	}
	return p, nil
}

func envLineKey(ln string) string {
	trimmed := strings.TrimSpace(ln)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return ""
	}
	trimmed = strings.TrimPrefix(trimmed, "export ")
	idx := strings.IndexByte(trimmed, '=')
	if idx <= 0 {
		return ""
	}
	return strings.TrimSpace(trimmed[:idx])
}

func parseEnvContent(raw []byte) map[string]string {
	out := make(map[string]string)
	for i, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if i == 0 {
			ln = strings.TrimPrefix(ln, "\uFEFF")
		}
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		ln = strings.TrimPrefix(ln, "export ")
		idx := strings.IndexByte(ln, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:idx])
		v := strings.TrimSpace(ln[idx+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		} else if h := strings.Index(v, " #"); h >= 0 {
			v = strings.TrimSpace(v[:h])
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// UpsertEnvValue sets key=value in a .env file in place (preserves unrelated lines/comments).
// Writes new bytes before truncating the tail, in place rather than temp-rename, so single-file
// bind mounts (e.g. Docker) work and a failed write never leaves a zero-length file.
func UpsertEnvValue(filePath, key, value string) error {
	raw, err := os.ReadFile(filePath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	lineValue := key + "=" + value
	var lines []string
	if len(raw) > 0 {
		for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			lines = append(lines, ln)
		}
		for len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
	}
	replaced := false
	for i, ln := range lines {
		candidate := ln
		if i == 0 {
			candidate = strings.TrimPrefix(candidate, "\uFEFF")
		}
		if envLineKey(candidate) == key {
			if !replaced {
				lines[i] = lineValue
				replaced = true
			} else {
				lines[i] = "# " + ln
			}
		}
	}
	if !replaced {
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, lineValue)
	}
	content := strings.Join(lines, "\n") + "\n"
	if parseEnvContent([]byte(content))[key] != value {
		return fmt.Errorf("refuse to write .env: serialized content failed round-trip validation")
	}

	f, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	data := []byte(content)
	n, werr := f.Write(data)
	if werr == nil && n != len(data) {
		werr = fmt.Errorf("short write to %s: wrote %d of %d bytes", filePath, n, len(data))
	}
	if werr == nil {
		werr = f.Truncate(int64(len(data)))
	}
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

func nextEnvFile(m *Manager) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.overrides.EnvFile
}

func (m *Manager) writeCurrentAdminPathLocked(envFile string) (bool, error) {
	p := m.Snapshot().AdminPath
	if err := UpsertEnvValue(envFile, "SUBCONVERTER_ADMIN_PATH", p); err != nil {
		return false, err
	}
	return true, nil
}

// PersistAdminPath writes the current AdminPath into .env under the env-write mutex.
func (m *Manager) PersistAdminPath() (bool, error) {
	m.envWriteMu.Lock()
	defer m.envWriteMu.Unlock()
	return m.writeCurrentAdminPathLocked(m.overrides.EnvFile)
}

// UpdateAdminPath validates and applies a new admin path in memory, then persists to .env
// while holding envWriteMu so concurrent updates cannot write a stale path last.
func (m *Manager) UpdateAdminPath(raw string) (cfg Config, persisted bool, err error) {
	p, err := ValidateAdminPath(raw)
	if err != nil {
		return m.Snapshot(), false, err
	}
	m.envWriteMu.Lock()
	defer m.envWriteMu.Unlock()
	m.mu.Lock()
	m.cfg.AdminPath = p
	m.mu.Unlock()

	envFile := nextEnvFile(m)
	ok, _ := m.writeCurrentAdminPathLocked(envFile)
	return m.Snapshot(), ok, nil
}

// ClaimAdminPathNotice reports the admin path only on the very first login of a path that
// was randomly generated (i.e. not already fixed in env/.env before this process started).
func (m *Manager) ClaimAdminPathNotice() (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.adminPathNoticeDone {
		return "", false
	}
	m.adminPathNoticeDone = true
	return m.cfg.AdminPath, true
}

func (m *Manager) ResetAdminPassword() (string, error) {
	pass, err := GenerateRandomPassword(24)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.adminPassword = pass
	m.mu.Unlock()
	return pass, nil
}
