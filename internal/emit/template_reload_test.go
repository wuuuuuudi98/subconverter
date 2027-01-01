package emit

import (
	"testing"
)

func TestTemplateReloadPlanCommitMissingDefaultFails(t *testing.T) {
	dir := t.TempDir()
	if err := InitTemplateStore(dir, "balanced"); err != nil {
		t.Fatal(err)
	}
	detail, ok := GetTemplate("mihomo", "balanced")
	if !ok {
		t.Fatal("builtin balanced template missing")
	}
	const name = "commit-race-tmpl"
	if err := SaveTemplate("mihomo", name, detail.Content); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = DeleteTemplate("mihomo", name)
	}()

	plan, err := PrepareReloadTemplates(name)
	if err != nil {
		t.Fatalf("prepare reload failed: %v", err)
	}

	// Simulate the template disappearing and store generation advancing before Commit.
	plan2, err := PrepareReloadTemplates("")
	if err != nil {
		t.Fatal(err)
	}
	if err := plan2.Commit(); err != nil {
		t.Fatalf("unrelated commit failed: %v", err)
	}
	if _, err := DeleteTemplate("mihomo", name); err != nil {
		t.Fatal(err)
	}

	before := DefaultTemplateName()
	if err := plan.Commit(); err == nil {
		t.Fatal("Commit must return error when requested default template no longer exists")
	}
	if after := DefaultTemplateName(); after == name || after != before {
		t.Fatalf("failed Commit must not publish changed default: before=%s after=%s", before, after)
	}
}

func TestTemplateReloadPlanCommitHappyPath(t *testing.T) {
	dir := t.TempDir()
	if err := InitTemplateStore(dir, "balanced"); err != nil {
		t.Fatal(err)
	}
	plan, err := PrepareReloadTemplates("balanced")
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Commit(); err != nil {
		t.Fatalf("commit failed: %v", err)
	}
	if DefaultTemplateName() != "balanced" {
		t.Fatalf("default template = %s, want balanced", DefaultTemplateName())
	}
}
