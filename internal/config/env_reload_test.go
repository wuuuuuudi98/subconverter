package config

import (
	"errors"
	"os"
	"testing"
)

func TestReloadEnvWithHooksCommitErrorRestoresState(t *testing.T) {
	clearSubconverterEnv(t)
	envPath := writeEnv(t, "SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_MAX_BODY_MB=20\n")
	m, _, err := Load(Overrides{EnvFile: envPath})
	if err != nil {
		t.Fatal(err)
	}
	curLevel := "info"
	m.SetLogLevelHook(func(level string) error {
		curLevel = level
		return nil
	})
	before := m.Snapshot()

	if err := os.WriteFile(envPath, []byte("SUBCONVERTER_LOG_LEVEL=debug\nSUBCONVERTER_MAX_BODY_MB=88\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commitCalled := false
	_, err = m.ReloadEnvWithHooks(nil, func() error {
		commitCalled = true
		return errors.New("template disappeared before commit")
	})
	if err == nil || !commitCalled {
		t.Fatalf("expected commit error, got err=%v commitCalled=%v", err, commitCalled)
	}
	after := m.Snapshot()
	if after.LogLevel != "info" || after.MaxBodyMB != 20 || !after.LastReloadedAt.Equal(before.LastReloadedAt) {
		t.Fatalf("config mutated on commit failure: before=%+v after=%+v", before, after)
	}
	if curLevel != "info" {
		t.Fatalf("external log level not rolled back: %s", curLevel)
	}
}
