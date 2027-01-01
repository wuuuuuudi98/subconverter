package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var allSubconverterEnvKeys = []string{
	"SUBCONVERTER_ENV_FILE",
	"SUBCONVERTER_ADDR",
	"SUBCONVERTER_LOG_DIR",
	"SUBCONVERTER_LOG_LEVEL",
	"SUBCONVERTER_ALLOW_GET_FETCH",
	"SUBCONVERTER_MAX_BODY_MB",
	"SUBCONVERTER_FETCH_TIMEOUT_SEC",
	"SUBCONVERTER_ADMIN_ENABLED",
	"SUBCONVERTER_ADMIN_PATH",
	"SUBCONVERTER_ADMIN_USER",
	"SUBCONVERTER_ADMIN_SESSION_TTL",
}

func clearSubconverterEnv(t *testing.T) {
	t.Helper()
	for _, k := range allSubconverterEnvKeys {
		t.Setenv(k, "")
	}
}

func writeEnv(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	return path
}

func strPtr(s string) *string { return &s }
func intPtr(n int) *int       { return &n }

func TestParseEnvFile(t *testing.T) {
	path := writeEnv(t,
		"\uFEFF# top comment\r\n"+
			"SUBCONVERTER_ADDR=:18080\r\n"+
			"export SUBCONVERTER_LOG_LEVEL=\"debug\"\n"+
			"SUBCONVERTER_ADMIN_USER='operator'\n"+
			"SUBCONVERTER_MAX_BODY_MB=42 # inline comment\n"+
			"SUBCONVERTER_FETCH_TIMEOUT_SEC=30# no space hash kept\n"+
			"   export   SUBCONVERTER_LOG_DIR   =   \"C:/logs with space\"   \n"+
			"# SUBCONVERTER_ADMIN_ENABLED=false\n"+
			"INVALID_LINE_WITHOUT_EQUALS\n"+
			"=missing_key\n",
	)

	vals, loaded, err := ParseEnvFile(path)
	if err != nil || !loaded {
		t.Fatalf("ParseEnvFile() err=%v loaded=%v", err, loaded)
	}
	want := map[string]string{
		"SUBCONVERTER_ADDR":              ":18080",
		"SUBCONVERTER_LOG_LEVEL":         "debug",
		"SUBCONVERTER_ADMIN_USER":        "operator",
		"SUBCONVERTER_MAX_BODY_MB":       "42",
		"SUBCONVERTER_FETCH_TIMEOUT_SEC": "30# no space hash kept",
	}
	for k, v := range want {
		if vals[k] != v {
			t.Errorf("vals[%q] = %q, want %q", k, vals[k], v)
		}
	}
	if vals["SUBCONVERTER_LOG_DIR"] != "C:/logs with space" {
		t.Errorf("padded export/quoted SUBCONVERTER_LOG_DIR = %q", vals["SUBCONVERTER_LOG_DIR"])
	}
	if _, exists := vals["SUBCONVERTER_ADMIN_ENABLED"]; exists {
		t.Errorf("commented key parsed: %q", vals["SUBCONVERTER_ADMIN_ENABLED"])
	}

	missing, loaded, err := ParseEnvFile(filepath.Join(t.TempDir(), "nonexistent.env"))
	if err != nil || loaded || len(missing) != 0 {
		t.Errorf("missing file: got len=%d loaded=%v err=%v, want empty false nil", len(missing), loaded, err)
	}
}

func TestLoadPrecedenceAndPassword(t *testing.T) {
	t.Run("OS env overrides .env and CLI overrides OS env", func(t *testing.T) {
		clearSubconverterEnv(t)
		envPath := writeEnv(t, "SUBCONVERTER_ADDR=:17001\nSUBCONVERTER_LOG_LEVEL=warn\nSUBCONVERTER_MAX_BODY_MB=33\nSUBCONVERTER_ADMIN_USER=fileuser\n")

		t.Setenv("SUBCONVERTER_ADDR", ":17002")
		t.Setenv("SUBCONVERTER_LOG_LEVEL", "info")

		m, pw, err := Load(Overrides{EnvFile: envPath, LogLevel: "ERROR"})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		cfg := m.Snapshot()
		if cfg.Addr != ":17002" {
			t.Errorf("Addr = %q, want OS env :17002", cfg.Addr)
		}
		if cfg.LogLevel != "error" {
			t.Errorf("LogLevel = %q, want CLI override lowercase error", cfg.LogLevel)
		}
		if cfg.MaxBodyMB != 33 {
			t.Errorf("MaxBodyMB = %d, want from .env 33", cfg.MaxBodyMB)
		}
		if cfg.AdminUser != "fileuser" {
			t.Errorf("AdminUser = %q, want from .env fileuser", cfg.AdminUser)
		}
		if pw == "" || pw != m.AdminPassword() {
			t.Errorf("password mismatch: returned len=%d, manager len=%d", len(pw), len(m.AdminPassword()))
		}
	})

	t.Run("runtime password is random and at least 24 chars", func(t *testing.T) {
		clearSubconverterEnv(t)
		envPath := writeEnv(t, "SUBCONVERTER_LOG_LEVEL=info\n")
		m1, pw1, err := Load(Overrides{EnvFile: envPath})
		if err != nil {
			t.Fatal(err)
		}
		m2, pw2, err := Load(Overrides{EnvFile: envPath})
		if err != nil {
			t.Fatal(err)
		}
		if len(pw1) < 24 || len(pw2) < 24 {
			t.Errorf("password lengths = %d, %d; want >=24", len(pw1), len(pw2))
		}
		if pw1 == pw2 {
			t.Errorf("two Load calls produced identical passwords: %q", pw1)
		}
		if m1.AdminPassword() != pw1 || m2.AdminPassword() != pw2 {
			t.Errorf("AdminPassword() does not match generated password")
		}
	})

	t.Run("no password generated when admin disabled", func(t *testing.T) {
		clearSubconverterEnv(t)
		envPath := writeEnv(t, "SUBCONVERTER_ADMIN_ENABLED=false\n")
		m, pw, err := Load(Overrides{EnvFile: envPath})
		if err != nil {
			t.Fatal(err)
		}
		if pw != "" || m.AdminPassword() != "" || m.Snapshot().AdminEnabled {
			t.Errorf("expected empty password with admin disabled, got pw=%q adminPW=%q enabled=%v", pw, m.AdminPassword(), m.Snapshot().AdminEnabled)
		}
	})
}

func TestUpdateRuntimeValidation(t *testing.T) {
	cases := []struct {
		name    string
		patch   RuntimePatch
		wantErr bool
	}{
		{"valid log level uppercase normalized", RuntimePatch{LogLevel: strPtr("WARN")}, false},
		{"invalid log level trace", RuntimePatch{LogLevel: strPtr("trace")}, true},
		{"invalid log level empty", RuntimePatch{LogLevel: strPtr("")}, true},
		{"max_body_mb zero", RuntimePatch{MaxBodyMB: intPtr(0)}, true},
		{"max_body_mb negative", RuntimePatch{MaxBodyMB: intPtr(-5)}, true},
		{"max_body_mb over 100", RuntimePatch{MaxBodyMB: intPtr(101)}, true},
		{"max_body_mb lower bound 1", RuntimePatch{MaxBodyMB: intPtr(1)}, false},
		{"max_body_mb upper bound 100", RuntimePatch{MaxBodyMB: intPtr(100)}, false},
		{"fetch_timeout_sec zero", RuntimePatch{FetchTimeoutSec: intPtr(0)}, true},
		{"fetch_timeout_sec over 120", RuntimePatch{FetchTimeoutSec: intPtr(121)}, true},
		{"fetch_timeout_sec lower bound 1", RuntimePatch{FetchTimeoutSec: intPtr(1)}, false},
		{"fetch_timeout_sec upper bound 120", RuntimePatch{FetchTimeoutSec: intPtr(120)}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearSubconverterEnv(t)
			envPath := writeEnv(t, "SUBCONVERTER_LOG_LEVEL=info\n")
			m, _, err := Load(Overrides{EnvFile: envPath})
			if err != nil {
				t.Fatal(err)
			}
			before := m.Snapshot()
			got, err := m.UpdateRuntime(tc.patch)
			if tc.wantErr {
				if err == nil {
					t.Errorf("UpdateRuntime(%+v) expected error, got %+v", tc.patch, got)
				}
				after := m.Snapshot()
				if after != before {
					t.Errorf("failed UpdateRuntime mutated config: before=%+v after=%+v", before, after)
				}
			} else if err != nil {
				t.Errorf("UpdateRuntime(%+v) unexpected error: %v", tc.patch, err)
			}
		})
	}
}

func TestReloadEnvAndHooks(t *testing.T) {
	clearSubconverterEnv(t)
	envPath := writeEnv(t, "SUBCONVERTER_ADDR=:18080\nSUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_MAX_BODY_MB=20\n")

	m, pw, err := Load(Overrides{EnvFile: envPath, Addr: ":19090"})
	if err != nil {
		t.Fatal(err)
	}
	startAddr := m.Snapshot().Addr

	var mu sync.Mutex
	var levels []string
	m.SetLogLevelHook(func(level string) error {
		mu.Lock()
		levels = append(levels, level)
		mu.Unlock()
		return nil
	})

	if err := os.WriteFile(envPath, []byte("SUBCONVERTER_ADDR=:29999\nSUBCONVERTER_LOG_LEVEL=debug\nSUBCONVERTER_MAX_BODY_MB=55\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := m.ReloadEnv()
	if err != nil {
		t.Fatalf("ReloadEnv: %v", err)
	}
	if cfg.LogLevel != "debug" || cfg.MaxBodyMB != 55 {
		t.Errorf("ReloadEnv did not refresh hot fields: LogLevel=%q MaxBodyMB=%d", cfg.LogLevel, cfg.MaxBodyMB)
	}
	if cfg.Addr != startAddr || cfg.Addr != ":19090" {
		t.Errorf("ReloadEnv changed startup-bound Addr to %q, want %q", cfg.Addr, startAddr)
	}
	if m.AdminPassword() != pw || pw == "" {
		t.Errorf("ReloadEnv changed AdminPassword")
	}
	mu.Lock()
	if len(levels) != 1 || levels[0] != "debug" {
		t.Errorf("hook calls after change = %v, want [debug]", levels)
	}
	mu.Unlock()

	if _, err := m.ReloadEnv(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(levels) != 1 {
		t.Errorf("hook should not fire when log level unchanged, calls=%v", levels)
	}
	mu.Unlock()
}

func TestAdminPathConflictsWithSubRoute(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"exact /sub", "/sub"},
		{"trailing slash normalized", "/sub/"},
		{"missing leading slash normalized", "sub"},
		{"OS env override", ""},
	}

	for _, tc := range cases[:3] {
		t.Run(tc.name, func(t *testing.T) {
			clearSubconverterEnv(t)
			envPath := writeEnv(t, "SUBCONVERTER_ADMIN_PATH="+tc.value+"\n")
			_, _, err := Load(Overrides{EnvFile: envPath})
			if err == nil {
				t.Fatalf("expected Load error for reserved SUBCONVERTER_ADMIN_PATH=%s, got nil", tc.value)
			}
			if !strings.Contains(err.Error(), "SUBCONVERTER_ADMIN_PATH") || !strings.Contains(err.Error(), `"/sub"`) {
				t.Errorf("error %v should mention SUBCONVERTER_ADMIN_PATH and reserved /sub", err)
			}
		})
	}

	t.Run("OS env override", func(t *testing.T) {
		clearSubconverterEnv(t)
		t.Setenv("SUBCONVERTER_ADMIN_PATH", "/sub")
		envPath := writeEnv(t, "SUBCONVERTER_ADMIN_PATH=/admin\n")
		if _, _, err := Load(Overrides{EnvFile: envPath}); err == nil {
			t.Fatal("expected Load error when OS env SUBCONVERTER_ADMIN_PATH=/sub overrides /admin")
		}
	})

	t.Run("non-conflicting sub path allowed", func(t *testing.T) {
		clearSubconverterEnv(t)
		envPath := writeEnv(t, "SUBCONVERTER_ADMIN_PATH=/sub-admin\n")
		m, _, err := Load(Overrides{EnvFile: envPath})
		if err != nil {
			t.Fatalf("Load failed for non-conflicting path /sub-admin: %v", err)
		}
		if got := m.Snapshot().AdminPath; got != "/sub-admin" {
			t.Errorf("AdminPath = %q, want /sub-admin", got)
		}
	})
}

func TestAdminPathConflictsWithShortSubRoute(t *testing.T) {
	for _, val := range []string{"/p", "/p/"} {
		t.Run("ValidateAdminPath "+val, func(t *testing.T) {
			if got, err := ValidateAdminPath(val); err == nil {
				t.Fatalf("ValidateAdminPath(%q) expected error, got %q", val, got)
			}
		})
		t.Run("Load .env "+val, func(t *testing.T) {
			clearSubconverterEnv(t)
			envPath := writeEnv(t, "SUBCONVERTER_ADMIN_PATH="+val+"\n")
			if _, _, err := Load(Overrides{EnvFile: envPath}); err == nil || !strings.Contains(err.Error(), "SUBCONVERTER_ADMIN_PATH") {
				t.Fatalf("expected Load error for SUBCONVERTER_ADMIN_PATH=%s, got %v", val, err)
			}
		})
		t.Run("OS env "+val, func(t *testing.T) {
			clearSubconverterEnv(t)
			t.Setenv("SUBCONVERTER_ADMIN_PATH", val)
			envPath := writeEnv(t, "SUBCONVERTER_ADMIN_PATH=/admin\n")
			if _, _, err := Load(Overrides{EnvFile: envPath}); err == nil {
				t.Fatalf("expected Load error when OS env SUBCONVERTER_ADMIN_PATH=%s overrides /admin", val)
			}
		})
	}

	t.Run("UpdateAdminPath rejects /p and /p/", func(t *testing.T) {
		clearSubconverterEnv(t)
		envPath := writeEnv(t, "SUBCONVERTER_ADMIN_PATH=/admin\n")
		m, _, err := Load(Overrides{EnvFile: envPath})
		if err != nil {
			t.Fatal(err)
		}
		for _, val := range []string{"/p", "/p/"} {
			if _, _, err := m.UpdateAdminPath(val); err == nil {
				t.Errorf("UpdateAdminPath(%q) expected error, got nil", val)
			}
		}
		if got := m.Snapshot().AdminPath; got != "/admin" {
			t.Fatalf("AdminPath changed after rejected updates: %q", got)
		}
	})
}
