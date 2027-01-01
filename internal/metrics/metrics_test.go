package metrics

import (
	"fmt"
	"strings"
	"testing"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func methodKeyCount(c map[string]int64) int {
	n := 0
	for k := range c {
		if strings.HasPrefix(k, "m:") {
			n++
		}
	}
	return n
}

func TestRecordConversionMethodBuckets(t *testing.T) {
	s := New()
	methods := []string{"GET", "HEAD", "POST", "PURGE", "PROPFIND", "BREW", "get", "", "OPTIONS", "DELETE"}
	for i := 0; i < 2000; i++ {
		s.RecordConversion(methods[i%len(methods)], model.TargetMihomo, model.SurgeVer6, 200, report.Report{})
	}
	if got := methodKeyCount(s.c); got != 4 {
		t.Fatalf("method keys must be exactly 4 buckets, got %d (%v)", got, s.c)
	}
	if _, ok := s.c["m:PURGE"]; ok {
		t.Fatal("raw HTTP method leaked into metric keys")
	}
	snap := s.Snapshot()
	if snap.TotalRequests != 2000 {
		t.Fatalf("unexpected total requests %d", snap.TotalRequests)
	}
	if snap.GetRequests != 200 || snap.HeadRequests != 200 || snap.PostRequests != 200 {
		t.Fatalf("unexpected method buckets: GET=%d HEAD=%d POST=%d", snap.GetRequests, snap.HeadRequests, snap.PostRequests)
	}
	wantOther := int64(2000 - 600)
	if got := s.c["m:other"]; got != wantOther {
		t.Fatalf("other bucket = %d, want %d (all keys: %v)", got, wantOther, s.c)
	}
	for _, m := range []string{fmt.Sprint(123), "TRACE", "CONNECT"} {
		s.RecordConversion(m, model.TargetMihomo, model.SurgeVer6, 500, report.Report{})
	}
	if got := methodKeyCount(s.c); got != 4 {
		t.Fatalf("method keys grew after extra methods: %v", s.c)
	}
}
