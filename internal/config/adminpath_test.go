package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"subconverter/internal/config"
)

func TestRandomDefaultAdminPath(t *testing.T) {
	for _, k := range []string{"SUBCONVERTER_ADMIN_PATH", "SUBCONVERTER_ENV_FILE"} {
		t.Setenv(k, "")
	}
	envPath := filepath.Join(t.TempDir(), ".env")
	m, _, err := config.Load(config.Overrides{EnvFile: envPath})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := m.Snapshot().AdminPath
	if !strings.HasPrefix(p, "/a-") || len(p) != 15 {
		t.Fatalf("default AdminPath = %q, want /a- + 12 hex chars", p)
	}
}

func TestUpsertEnvValue(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	orig := "# comment\nSUBCONVERTER_ADDR=:9090\nexport SUBCONVERTER_ADMIN_PATH=/old\n"
	if err := os.WriteFile(p, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.UpsertEnvValue(p, "SUBCONVERTER_ADMIN_PATH", "/new-path"); err != nil {
		t.Fatal(err)
	}
	if err := config.UpsertEnvValue(p, "SUBCONVERTER_LOG_LEVEL", "debug"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	s := string(b)
	if !strings.Contains(s, "SUBCONVERTER_ADMIN_PATH=/new-path\n") || strings.Contains(s, "/old") {
		t.Errorf("unexpected content after replace:\n%s", s)
	}
	if !strings.Contains(s, "# comment") || !strings.Contains(s, "SUBCONVERTER_ADDR=:9090") ||
		!strings.Contains(s, "SUBCONVERTER_LOG_LEVEL=debug") {
		t.Errorf("unrelated lines not preserved:\n%s", s)
	}
}

func valsAfterBOM(p string) string {
	vals, _, _ := config.ParseEnvFile(p)
	return vals["SUBCONVERTER_ADMIN_PATH"]
}

func TestUpdateAndResetAdminPathAndPassword(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("SUBCONVERTER_ADMIN_PATH=/a-initial00000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, oldPass, err := config.Load(config.Overrides{EnvFile: envPath})
	if err != nil {
		t.Fatal(err)
	}
	cfg, persisted, err := m.UpdateAdminPath("custom-entry")
	if err != nil || !persisted || cfg.AdminPath != "/custom-entry" {
		t.Fatalf("UpdateAdminPath got cfg.AdminPath=%q persisted=%v err=%v", cfg.AdminPath, persisted, err)
	}
	fresh, _, err := config.Load(config.Overrides{EnvFile: envPath})
	if err != nil || fresh.Snapshot().AdminPath != "/custom-entry" {
		t.Fatalf("reloaded AdminPath = %q (err=%v), want /custom-entry fixed", fresh.Snapshot().AdminPath, err)
	}
	for _, bad := range []string{"/api", "api", "/api/", "/api/admin/x", "/panel/./entry", "/a//b", "/%61dmin", "/panel/../admin", "/a b"} {
		if _, _, err := m.UpdateAdminPath(bad); err == nil {
			t.Errorf("expected path validation error for %q", bad)
		}
	}
	if m.Snapshot().AdminPath != "/custom-entry" {
		t.Fatal("invalid AdminPath updates must not change current AdminPath")
	}
	if _, _, err := m.UpdateAdminPath("/panel/entry"); err != nil {
		t.Errorf("canonical sub-path should be accepted: %v", err)
	}
	m.UpdateAdminPath("/custom-entry")

	// Spaces around '=' and duplicate keys must all be normalized so ParseEnvFile reads new value.
	m2env := filepath.Join(dir, "dup.env")
	_ = os.WriteFile(m2env, []byte("SUBCONVERTER_ADMIN_PATH = /old-spaced\nexport SUBCONVERTER_ADMIN_PATH=/second\n"), 0o600)
	if err := config.UpsertEnvValue(m2env, "SUBCONVERTER_ADMIN_PATH", "/fresh"); err != nil {
		t.Fatal(err)
	}
	vals, _, _ := config.ParseEnvFile(m2env)
	if vals["SUBCONVERTER_ADMIN_PATH"] != "/fresh" {
		t.Errorf("ParseEnvFile got %q after upsert over spaced/duplicate keys", vals["SUBCONVERTER_ADMIN_PATH"])
	}
	bomEnv := filepath.Join(dir, "bom.env")
	_ = os.WriteFile(bomEnv, []byte("\uFEFFSUBCONVERTER_ADMIN_PATH=/bom-old\n"), 0o600)
	if err := config.UpsertEnvValue(bomEnv, "SUBCONVERTER_ADMIN_PATH", "/bom-new"); err != nil {
		t.Fatal(err)
	}
	bomRaw, _ := os.ReadFile(bomEnv)
	if strings.Count(string(bomRaw), "SUBCONVERTER_ADMIN_PATH=") != 1 || valsAfterBOM(bomEnv) != "/bom-new" {
		t.Errorf("BOM first-line upsert left stale/duplicate key: %q", string(bomRaw))
	}
	if m.Snapshot().AdminPath != "/custom-entry" {
		t.Fatal("invalid update should not change in-memory AdminPath")
	}

	newPass, err := m.ResetAdminPassword()
	if err != nil || len(newPass) != 24 || newPass == oldPass {
		t.Fatalf("ResetAdminPassword returned %q err=%v", newPass, err)
	}
	if m.AdminPassword() != newPass {
		t.Fatal("Manager.AdminPassword did not update after reset")
	}
}
