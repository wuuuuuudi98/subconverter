package emit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"subconverter/internal/model"
)

func TestRuleExpandAttemptBudgetCountsFailures(t *testing.T) {
	var lines strings.Builder
	lines.WriteString("[Rule]\n")
	const totalRules = maxRuleExpandAttempts + 10
	for i := 0; i < totalRules; i++ {
		fmt.Fprintf(&lines, "RULE-SET,http://example.invalid/unique-set-%d,DIRECT\n", i)
	}
	lines.WriteString("FINAL,DIRECT\n")

	var calls atomic.Int64
	fetch := func(ctx context.Context, u string) ([]byte, error) {
		calls.Add(1)
		return nil, errors.New("simulated upstream failure")
	}
	_, degraded := ExpandRules(context.Background(), model.TargetSurge, lines.String(), fetch)
	if got := int(calls.Load()); got != maxRuleExpandAttempts {
		t.Fatalf("fetch attempts = %d, want capped at %d", got, maxRuleExpandAttempts)
	}
	if degraded != totalRules {
		t.Fatalf("degraded = %d, want %d (all failed expansions counted)", degraded, totalRules)
	}
}

func TestRuleExpandSessionDeadline(t *testing.T) {
	var called atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s := &ruleExpansionSession{
		ctx:      ctx,
		fetchFn:  func(ctx context.Context, u string) ([]byte, error) { called.Add(1); return []byte("DOMAIN,a.com"), nil },
		deadline: time.Now().Add(-time.Second),
	}
	if _, err := s.fetch("http://example.invalid/deadline-test"); err == nil {
		t.Fatal("expected expired session deadline to fail")
	}
	if called.Load() != 0 {
		t.Fatal("fetchFn must not be called after session deadline")
	}
}
