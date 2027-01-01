package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"subconverter/internal/config"
	"subconverter/internal/emit"
)

func TestReloadEnvCommitFailureRollsBackEverything(t *testing.T) {
	const raceName = "reload-race-tmpl"
	if err := emit.InitTemplateStore(t.TempDir(), "balanced"); err != nil {
		t.Fatal(err)
	}
	detail, ok := emit.GetTemplate("mihomo", "balanced")
	if !ok {
		t.Fatal("builtin balanced template missing")
	}
	if err := emit.SaveTemplate("mihomo", raceName, detail.Content); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = emit.DeleteTemplate("mihomo", raceName)
		_ = emit.InitTemplateStore(t.TempDir(), "balanced")
	}()

	envDir := t.TempDir()
	envFile := filepath.Join(envDir, ".env")
	initialEnv := "SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_DEFAULT_TEMPLATE=balanced\nSUBCONVERTER_MAX_BODY_MB=20\nSUBCONVERTER_ADMIN_PATH=/panel-fixed\n"
	if err := os.WriteFile(envFile, []byte(initialEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"SUBCONVERTER_LOG_LEVEL", "SUBCONVERTER_DEFAULT_TEMPLATE", "SUBCONVERTER_MAX_BODY_MB", "SUBCONVERTER_ADMIN_PATH"} {
		t.Setenv(k, "")
	}
	mgr, pass, err := config.Load(config.Overrides{EnvFile: envFile})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	externalLevel := "info"
	deletedRace := false
	mgr.SetLogLevelHook(func(level string) error {
		mu.Lock()
		externalLevel = level
		mu.Unlock()
		if level == "debug" {
			// Simulate target default template disappearing between prepare and commit.
			if _, derr := emit.DeleteTemplate("mihomo", raceName); derr == nil {
				mu.Lock()
				deletedRace = true
				mu.Unlock()
			}
		}
		return nil
	})

	h := NewHandler(mgr, nil, nil, nil)
	loginBody, _ := json.Marshal(map[string]string{"username": mgr.Snapshot().AdminUser, "password": pass})
	lr := httptest.NewRequest(http.MethodPost, "/api/admin/login", bytes.NewReader(loginBody))
	lr.Header.Set("Content-Type", "application/json")
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, lr)
	if lw.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", lw.Code, lw.Body.String())
	}
	sessionCookie := lw.Result().Cookies()[0]

	before := mgr.Snapshot()
	beforeEnv := envFile
	newEnv := "SUBCONVERTER_LOG_LEVEL=debug\nSUBCONVERTER_DEFAULT_TEMPLATE=" + raceName + "\nSUBCONVERTER_MAX_BODY_MB=55\nSUBCONVERTER_ADMIN_PATH=/panel-fixed\n"
	if err := os.WriteFile(beforeEnv, []byte(newEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/admin/reload-env", nil)
	req.AddCookie(sessionCookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	mu.Lock()
	wasDeleted := deletedRace
	gotExternalLevel := externalLevel
	mu.Unlock()
	if !wasDeleted {
		t.Fatal("test setup failed: race template did not disappear between prepare and commit")
	}
	if w.Code == http.StatusOK {
		t.Fatalf("reload-env must not report success when default template commit fails: %s", w.Body.String())
	}
	after := mgr.Snapshot()
	if after.LogLevel != before.LogLevel || after.MaxBodyMB != before.MaxBodyMB || after.DefaultTemplate != before.DefaultTemplate {
		t.Fatalf("config changed on failed reload-env: before=%+v after=%+v", before, after)
	}
	if !after.LastReloadedAt.Equal(before.LastReloadedAt) {
		t.Fatalf("LastReloadedAt changed on failed reload: before=%s after=%s (elapsed %s)", before.LastReloadedAt, after.LastReloadedAt, time.Since(before.LastReloadedAt))
	}
	if gotExternalLevel != "info" {
		t.Fatalf("external log level left at %q instead of rolled back to info", gotExternalLevel)
	}
	if emit.DefaultTemplateName() != "balanced" {
		t.Fatalf("registry default template = %q, want balanced", emit.DefaultTemplateName())
	}
}

func TestReloadEnvLogHookFailureLeavesTemplatesUncommitted(t *testing.T) {
	const keepName = "reload-keep-tmpl"
	if err := emit.InitTemplateStore(t.TempDir(), "balanced"); err != nil {
		t.Fatal(err)
	}
	detail, _ := emit.GetTemplate("mihomo", "balanced")
	if err := emit.SaveTemplate("mihomo", keepName, detail.Content); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = emit.DeleteTemplate("mihomo", keepName)
		_ = emit.InitTemplateStore(t.TempDir(), "balanced")
	}()

	envDir := t.TempDir()
	envFile := filepath.Join(envDir, ".env")
	if err := os.WriteFile(envFile, []byte("SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_DEFAULT_TEMPLATE=balanced\nSUBCONVERTER_ADMIN_PATH=/panel-fixed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"SUBCONVERTER_LOG_LEVEL", "SUBCONVERTER_DEFAULT_TEMPLATE", "SUBCONVERTER_ADMIN_PATH"} {
		t.Setenv(k, "")
	}
	mgr, pass, err := config.Load(config.Overrides{EnvFile: envFile})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetLogLevelHook(func(level string) error {
		if level == "debug" {
			return errors.New("simulated log level hook failure")
		}
		return nil
	})

	h := NewHandler(mgr, nil, nil, nil)
	loginBody, _ := json.Marshal(map[string]string{"username": mgr.Snapshot().AdminUser, "password": pass})
	lr := httptest.NewRequest(http.MethodPost, "/api/admin/login", bytes.NewReader(loginBody))
	lr.Header.Set("Content-Type", "application/json")
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, lr)
	if lw.Code != http.StatusOK {
		t.Fatalf("login failed: %d", lw.Code)
	}
	sessionCookie := lw.Result().Cookies()[0]
	before := mgr.Snapshot()

	if err := os.WriteFile(envFile, []byte("SUBCONVERTER_LOG_LEVEL=debug\nSUBCONVERTER_DEFAULT_TEMPLATE="+keepName+"\nSUBCONVERTER_ADMIN_PATH=/panel-fixed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/admin/reload-env", nil)
	req.AddCookie(sessionCookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code == http.StatusOK {
		t.Fatalf("expected reload failure when log hook fails, got 200")
	}
	after := mgr.Snapshot()
	if after.DefaultTemplate != "balanced" || after.LogLevel != "info" || !after.LastReloadedAt.Equal(before.LastReloadedAt) {
		t.Fatalf("config mutated on log hook failure: %+v", after)
	}
	if emit.DefaultTemplateName() != "balanced" {
		t.Fatalf("templates committed despite log hook failure: default=%q", emit.DefaultTemplateName())
	}
}
