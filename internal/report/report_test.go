package report

import "testing"

func TestReportMergeAndClone(t *testing.T) {
	a := New()
	a.AddExported()
	a.AddSkip("bad-type")
	a.AddSkip("bad-type")
	a.AddDegrade("tls")

	b := New()
	b.AddExported()
	b.AddSkip("unsupported")
	b.AddSkip("bad-type")
	b.AddDegrade("udp")

	a.Merge(b)
	if a.ExportedNodes != 2 || a.SkippedNodes != 4 || a.DegradedParams != 2 {
		t.Fatalf("unexpected totals: %+v", a)
	}
	if a.SkippedByReason["bad-type"] != 3 || a.SkippedByReason["unsupported"] != 1 {
		t.Fatalf("unexpected skipped counts: %+v", a.SkippedByReason)
	}
	if a.DegradedByReason["tls"] != 1 || a.DegradedByReason["udp"] != 1 {
		t.Fatalf("unexpected degraded counts: %+v", a.DegradedByReason)
	}

	c := a.Clone()
	c.SkippedByReason["bad-type"] = 999
	c.DegradedByReason["udp"] = 999
	c.AddExported()
	if a.SkippedByReason["bad-type"] != 3 || a.DegradedByReason["udp"] != 1 || a.ExportedNodes != 2 {
		t.Fatalf("mutating clone modified original: %+v vs %+v", a, c)
	}

	var nilMaps Report
	merged := nilMaps
	merged.Merge(Report{SkippedByReason: map[string]int{"x": 1}})
	if merged.SkippedByReason["x"] != 1 {
		t.Fatalf("merge into nil map failed: %+v", merged)
	}
}
