package filter_test

import (
	"fmt"
	"math/rand"
	"regexp"
	"testing"

	"subconverter/internal/filter"
	"subconverter/internal/model"
)

// PropFilterOrderUniquenessAndChainIdentity verifies C06, C07, and C08 across 300 randomized trials.
func TestPropertyFilterOrderUniquenessAndChains(t *testing.T) {
	rng := rand.New(rand.NewSource(20270101))
	pool := []string{"HK", "US", "JP", "Relay", "B", "B-2", "Node", ""}
	regexPool := []*regexp.Regexp{
		regexp.MustCompile(`^HK`),
		regexp.MustCompile(`Relay`),
		regexp.MustCompile(`^B$`),
		regexp.MustCompile(`US|JP`),
	}

	for trial := 0; trial < 300; trial++ {
		n := rng.Intn(35)
		nodes := make([]model.Proxy, n)
		for i := 0; i < n; i++ {
			nodes[i] = model.Proxy{
				Type:     model.ProxySS,
				Name:     pool[rng.Intn(len(pool))],
				Server:   fmt.Sprintf("h%d.example.com", i),
				Port:     8000 + i,
				SourceID: rng.Intn(3) + 1,
			}
		}
		// Add random intra-source and external chains.
		for i := 0; i < n; i++ {
			switch rng.Intn(4) {
			case 0:
				nodes[i].UnderlyingProxy = pool[rng.Intn(len(pool)-1)]
			case 1:
				nodes[i].UnderlyingProxy = "EXTERNAL-POLICY"
			}
		}

		var inc, exc []*regexp.Regexp
		if rng.Intn(2) == 0 {
			inc = append(inc, regexPool[rng.Intn(len(regexPool))])
		}
		if rng.Intn(2) == 0 {
			exc = append(exc, regexPool[rng.Intn(len(regexPool))])
		}

		// Record ground truth pre-filter counts per source.
		type sk struct {
			src  int
			name string
		}
		baseName := func(p model.Proxy) string {
			if p.Name != "" {
				return p.Name
			}
			return fmt.Sprintf("%s-%s:%d", p.Type, p.Server, p.Port)
		}
		origCount := map[sk]int{}
		for _, p := range nodes {
			origCount[sk{p.SourceID, baseName(p)}]++
		}

		out := filter.Apply(nodes, inc, exc)

		// Property 1 (C06): all final names are unique and match filter predicates.
		seen := make(map[string]bool, len(out))
		keptByOrig := map[sk][]string{}
		outIdx := 0
		for _, orig := range nodes {
			excluded := len(exc) > 0 && exc[0].MatchString(orig.Name)
			included := len(inc) == 0 || inc[0].MatchString(orig.Name)
			if excluded || !included {
				continue
			}
			if outIdx >= len(out) {
				t.Fatalf("trial %d: output shorter than expected", trial)
			}
			got := out[outIdx]
			outIdx++
			if got.Port != orig.Port || got.SourceID != orig.SourceID {
				t.Fatalf("trial %d: order broken at %d: got port=%d src=%d, want port=%d src=%d",
					trial, outIdx-1, got.Port, got.SourceID, orig.Port, orig.SourceID)
			}
			if seen[got.Name] {
				t.Fatalf("trial %d: duplicate final name %q", trial, got.Name)
			}
			seen[got.Name] = true
			keptByOrig[sk{orig.SourceID, baseName(orig)}] = append(keptByOrig[sk{orig.SourceID, baseName(orig)}], got.Name)
		}
		if outIdx != len(out) {
			t.Fatalf("trial %d: output length %d != expected %d", trial, len(out), outIdx)
		}

		// Property 2 (C07 & C08): chain references preserve exact source identity or mark dropped/ambiguous.
		outIdx = 0
		for _, orig := range nodes {
			excluded := len(exc) > 0 && exc[0].MatchString(orig.Name)
			included := len(inc) == 0 || inc[0].MatchString(orig.Name)
			if excluded || !included {
				continue
			}
			got := out[outIdx]
			outIdx++
			if orig.UnderlyingProxy == "" {
				continue
			}
			k := sk{orig.SourceID, orig.UnderlyingProxy}
			if origCount[k] == 0 {
				if got.UnderlyingProxy != orig.UnderlyingProxy || got.UnderlyingDropped || got.UnderlyingAmbiguous {
					t.Fatalf("trial %d: external policy altered: got=%+v orig=%q", trial, got, orig.UnderlyingProxy)
				}
				continue
			}
			finals := keptByOrig[k]
			switch len(finals) {
			case 0:
				if !got.UnderlyingDropped {
					t.Fatalf("trial %d: filtered target %q not marked UnderlyingDropped", trial, orig.UnderlyingProxy)
				}
			case 1:
				if got.UnderlyingProxy != finals[0] || got.UnderlyingDropped || got.UnderlyingAmbiguous {
					t.Fatalf("trial %d: chain rewrite mismatch: got=%q (drop=%v amb=%v), want %q",
						trial, got.UnderlyingProxy, got.UnderlyingDropped, got.UnderlyingAmbiguous, finals[0])
				}
			default:
				if !got.UnderlyingAmbiguous {
					t.Fatalf("trial %d: ambiguous target %q not marked UnderlyingAmbiguous", trial, orig.UnderlyingProxy)
				}
			}
		}
	}
}
