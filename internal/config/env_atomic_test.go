package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpsertEnvValueAtomicAndPermissions(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, ".env")
	if err := os.WriteFile(file, []byte("SUBCONVERTER_LOG_LEVEL=info\nFOO=bar\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	beforePerm := beforeInfo.Mode().Perm()
	if err := UpsertEnvValue(file, "SUBCONVERTER_ADMIN_PATH", "/a-secret"); err != nil {
		t.Fatal(err)
	}
	if err := UpsertEnvValue(file, "SUBCONVERTER_ADMIN_PATH", "/a-new"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if strings.Count(content, "SUBCONVERTER_ADMIN_PATH=/a-new") != 1 || strings.Contains(content, "/a-secret") {
		t.Fatalf("unexpected env content: %s", content)
	}
	if !strings.Contains(content, "FOO=bar") {
		t.Fatalf("existing keys lost: %s", content)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != beforePerm {
		t.Fatalf("permissions not preserved: before %o after %o", beforePerm, info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
}

func TestUpsertEnvValuePreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "real-target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(targetDir, "real.env")
	if err := os.WriteFile(realFile, []byte("FOO=bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, ".env")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}

	if err := UpsertEnvValue(linkPath, "SUBCONVERTER_ADMIN_PATH", "/a-symlink"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("UpsertEnvValue replaced the symlink itself instead of writing its target")
	}
	raw, err := os.ReadFile(realFile)
	if err != nil || !strings.Contains(string(raw), "SUBCONVERTER_ADMIN_PATH=/a-symlink") || !strings.Contains(string(raw), "FOO=bar") {
		t.Fatalf("target content wrong: %q err=%v", raw, err)
	}
	entries, _ := os.ReadDir(targetDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file in target dir: %s", e.Name())
		}
	}
}

func TestUpsertEnvValueTempCreateFailureFallsBack(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, ".env")
	if err := os.WriteFile(file, []byte("FOO=bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := createTempFileHook
	createTempFileHook = func(dir, pattern string) (*os.File, error) { return nil, os.ErrPermission }
	defer func() { createTempFileHook = orig }()

	if err := UpsertEnvValue(file, "SUBCONVERTER_ADMIN_PATH", "/a-fallback2"); err != nil {
		t.Fatalf("temp-create failure should fall back to in-place write: %v", err)
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), "FOO=bar") || !strings.Contains(string(raw), "SUBCONVERTER_ADMIN_PATH=/a-fallback2") {
		t.Fatalf("fallback content wrong: %q", raw)
	}
}

func TestUpsertEnvValueSyncFailureDoesNotFallbackOrCorrupt(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, ".env")
	original := []byte("FOO=bar\nLONG_LINE=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n")
	if err := os.WriteFile(file, original, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := syncTempFileHook
	syncTempFileHook = func(f *os.File) error { return errors.New("simulated ENOSPC on sync") }
	defer func() { syncTempFileHook = orig }()

	err := UpsertEnvValue(file, "SUBCONVERTER_ADMIN_PATH", "/x")
	if err == nil {
		t.Fatal("sync failure must return error, not fall back to in-place overwrite")
	}
	after, rerr := os.ReadFile(file)
	if rerr != nil || string(after) != string(original) {
		t.Fatalf("original file bytes must remain untouched on temp Sync failure, got %q err=%v", after, rerr)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
}

func TestUpsertEnvValueFallbackToInPlace(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "bound.env")
	if err := os.WriteFile(target, []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Simulate an atomic-rename failure by making renameFileHook fail once.
	orig := renameFileHook
	renameFileHook = func(oldpath, newpath string) error { return os.ErrPermission }
	defer func() { renameFileHook = orig }()
	if err := UpsertEnvValue(target, "SUBCONVERTER_ADMIN_PATH", "/a-fallback"); err != nil {
		t.Fatalf("fallback write failed: %v", err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "A=1") || !strings.Contains(string(raw), "SUBCONVERTER_ADMIN_PATH=/a-fallback") {
		t.Fatalf("fallback lost content: %q", raw)
	}
}
