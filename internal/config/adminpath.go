package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const adminPathKey = "SUBCONVERTER_ADMIN_PATH"

func generateRandomAdminPath() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("generate random admin path: %v", err))
	}
	return "/a-" + hex.EncodeToString(b)
}
func ValidateAdminPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("invalid SUBCONVERTER_ADMIN_PATH %q: must not be empty", raw)
	}
	p = "/" + strings.TrimRight(strings.TrimPrefix(p, "/"), "/")
	for i := 0; i < len(p); i++ {
		if c := p[i]; !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.IndexByte("-_.~/", c) >= 0) {
			return "", fmt.Errorf("invalid SUBCONVERTER_ADMIN_PATH %q: only unreserved URL path characters are allowed", p)
		}
	}
	if path.Clean(p) != p || strings.Contains(p, "..") || p == "/" || p == "/healthz" || p == "/index.html" || p == "/sub" || strings.HasPrefix(p, "/sub/") || p == "/p" || strings.HasPrefix(p, "/p/") || p == "/api" || strings.HasPrefix(p, "/api/") {
		return "", fmt.Errorf("invalid SUBCONVERTER_ADMIN_PATH %q: non-canonical path or conflicts with reserved route", p)
	}
	return p, nil
}
func UpsertEnvValue(filePath, key, value string) error {
	raw, err := os.ReadFile(filePath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	lineValue, replaced := key+"="+value, false
	for i, ln := range lines {
		if k, _, ok := parseEnvLine(ln); ok && k == key {
			if replaced {
				lines[i] = "# " + ln
			} else {
				lines[i], replaced = lineValue, true
			}
		}
	}
	if !replaced {
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, lineValue)
	}
	content, found := strings.Join(lines, "\n")+"\n", ""
	for _, ln := range strings.Split(content, "\n") {
		if k, v, ok := parseEnvLine(ln); ok && k == key {
			found = v
		}
	}
	if found != value {
		return fmt.Errorf("refuse to write .env: serialized content failed round-trip validation")
	}
	data := []byte(content)
	target := filePath
	if info, err := os.Lstat(filePath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		resolved, rerr := filepath.EvalSymlinks(filePath)
		if rerr != nil {
			return writeEnvInPlace(filePath, data)
		}
		target = resolved
	}
	if err := replaceFileAtomic(target, data, permForEnvFile(target)); err != nil {
		if errors.Is(err, errEnvInPlaceFallback) {
			return writeEnvInPlace(target, data)
		}
		return err
	}
	return nil
}

func permForEnvFile(filePath string) os.FileMode {
	if info, err := os.Stat(filePath); err == nil && info.Mode().IsRegular() {
		return info.Mode().Perm()
	}
	return 0o600
}

var errEnvInPlaceFallback = errors.New("in-place env write fallback")

var (
	renameFileHook     = os.Rename
	createTempFileHook = os.CreateTemp
	syncTempFileHook   = func(f *os.File) error { return f.Sync() }
)

func replaceFileAtomic(filePath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(filePath)
	tmp, err := createTempFileHook(dir, "."+filepath.Base(filePath)+".tmp-*")
	if err != nil {
		return fmt.Errorf("%w: create temp: %v", errEnvInPlaceFallback, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if n, werr := tmp.Write(data); werr != nil {
		tmp.Close()
		return werr
	} else if n != len(data) {
		tmp.Close()
		return fmt.Errorf("short write to %s: wrote %d of %d bytes", tmpName, n, len(data))
	}
	if err := syncTempFileHook(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renameFileHook(tmpName, filePath); err != nil {
		return fmt.Errorf("%w: rename: %v", errEnvInPlaceFallback, err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func writeEnvInPlace(filePath string, data []byte) error {
	f, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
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
func (m *Manager) writeAdminPathLocked() (bool, error) {
	m.mu.RLock()
	p, envFile := m.cfg.AdminPath, m.overrides.EnvFile
	m.mu.RUnlock()
	err := UpsertEnvValue(envFile, adminPathKey, p)
	m.mu.Lock()
	m.adminPathPersistFailed = err != nil
	m.mu.Unlock()
	return err == nil, err
}
func (m *Manager) PersistAdminPath() (bool, error) {
	m.envWriteMu.Lock()
	defer m.envWriteMu.Unlock()
	return m.writeAdminPathLocked()
}
func (m *Manager) AdminPathPersistFailed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.adminPathPersistFailed
}
func (m *Manager) UpdateAdminPath(raw string) (Config, bool, error) {
	p, err := ValidateAdminPath(raw)
	if err != nil {
		return m.Snapshot(), false, err
	}
	m.envWriteMu.Lock()
	defer m.envWriteMu.Unlock()
	m.mu.Lock()
	m.cfg.AdminPath = p
	m.mu.Unlock()
	ok, _ := m.writeAdminPathLocked()
	return m.Snapshot(), ok, nil
}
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
