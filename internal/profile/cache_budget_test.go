package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"subconverter/internal/config"
)

func TestMemSnapshotByteBudgetEviction(t *testing.T) {
	s := &Store{}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	// Each entry ~100 bytes; budget allows ~3 entries, cap 10.
	budget := int64(350)
	s.putMemSnapshotBudgetLocked("a", make([]byte, 100), 10, budget)
	s.putMemSnapshotBudgetLocked("b", make([]byte, 100), 10, budget)
	s.putMemSnapshotBudgetLocked("c", make([]byte, 100), 10, budget)
	// Touch "a" so it is most recently used; "b" should be evicted next.
	s.deleteMemSnapshotLocked("missing")
	if _, ok := s.memSnapshotDataLocked("a"); !ok {
		t.Fatal("a missing")
	}
	s.putMemSnapshotBudgetLocked("d", make([]byte, 100), 10, budget)
	if _, ok := s.memSnapshots["b"]; ok {
		t.Fatal("least recently used entry b should be evicted under byte budget")
	}
	for _, k := range []string{"a", "c", "d"} {
		if _, ok := s.memSnapshots[k]; !ok {
			t.Fatalf("recent key %s should remain", k)
		}
	}
	if s.memBytes > budget {
		t.Fatalf("memBytes %d exceeds budget %d", s.memBytes, budget)
	}

	// Entry count limit also respected independently of bytes.
	for i := 0; i < 20; i++ {
		s.putMemSnapshotBudgetLocked(strings.Repeat("x", i+1), []byte("z"), 5, 1<<20)
	}
	if len(s.memSnapshots) > 5 {
		t.Fatalf("entry count %d exceeds limit 5", len(s.memSnapshots))
	}
}

func TestSnapGenBoundedAndGenerationGuard(t *testing.T) {
	s := &Store{snapGen: make(map[string]uint64)}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.snapGen["k0"] = 0
	oldGen := s.effectiveSnapGenLocked("k0")
	s.snapGen["k0"] = s.effectiveSnapGenLocked("k0") + 1
	s.pruneSnapGenLocked()
	if s.snapGen["k0"] == oldGen {
		t.Fatal("invalidation must advance generation")
	}
	for i := 0; i < maxSnapGenEntries+100; i++ {
		s.snapGen["key-"+strconv.Itoa(i)] = uint64(i) + 10
	}
	s.pruneSnapGenLocked()
	if len(s.snapGen) > maxSnapGenEntries {
		t.Fatalf("snapGen not bounded: %d", len(s.snapGen))
	}
	// A retained key's generation must NOT be changed by pruning unrelated keys.
	s.snapGen["retained-high"] = uint64(maxSnapGenEntries) * 10
	before := s.effectiveSnapGenLocked("retained-high")
	for i := 0; i < maxSnapGenEntries; i++ {
		s.snapGen["low-"+strconv.Itoa(i)] = 1
	}
	s.pruneSnapGenLocked()
	if got := s.effectiveSnapGenLocked("retained-high"); got != before {
		t.Fatalf("prune modified generation of non-invalidated key: before=%d after=%d", before, got)
	}
}

func TestSelfRegisterQuotaReserve(t *testing.T) {
	cases := []struct {
		maxSpaces int
		selfOK    int
	}{
		{maxSpaces: 10, selfOK: 9},
		{maxSpaces: 200, selfOK: 180},
		{maxSpaces: 5, selfOK: 5},
	}
	for _, tc := range cases {
		cfg := config.Config{ExpertEnabled: true, ExpertSelfRegister: true, ExpertMaxSpaces: tc.maxSpaces}
		s, err := NewStore(t.TempDir(), func() config.Config { return cfg })
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < tc.selfOK; i++ {
			if _, _, err := s.CreateSpace("s", false, 0); err != nil {
				t.Fatalf("maxSpaces=%d self register #%d failed: %v", tc.maxSpaces, i+1, err)
			}
		}
		if _, _, err := s.CreateSpace("extra", false, 0); !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("maxSpaces=%d expected ErrQuotaExceeded after %d self spaces, got %v", tc.maxSpaces, tc.selfOK, err)
		}
		if tc.maxSpaces >= 10 {
			remainingAdmin := tc.maxSpaces - tc.selfOK
			for i := 0; i < remainingAdmin; i++ {
				if _, _, err := s.CreateSpace("admin", true, 0); err != nil {
					t.Fatalf("admin issue #%d within quota failed: %v", i+1, err)
				}
			}
		}
		if _, _, err := s.CreateSpace("admin-over", true, 0); !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("admin over total quota must fail with ErrQuotaExceeded, got %v", err)
		}
		s.Close()
	}
}

func TestTokenIndexErrorRedactsToken(t *testing.T) {
	dir := t.TempDir()
	token := "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
	if err := os.MkdirAll(filepath.Join(dir, "spaces"), 0o700); err != nil {
		t.Fatal(err)
	}
	tokensDir := filepath.Join(dir, "tokens")
	if err := os.MkdirAll(tokensDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badFile := filepath.Join(tokensDir, token+".json")
	if err := os.WriteFile(badFile, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{ExpertEnabled: true}
	_, err := NewStore(dir, func() config.Config { return cfg })
	if err == nil {
		t.Fatal("expected scan error for corrupt token index")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("error leaks full token filename: %v", err)
	}
	if !strings.Contains(err.Error(), "token-") {
		t.Fatalf("expected redacted token label in error, got: %v", err)
	}

	// Missing/unreadable token index file: *os.PathError inside readBoundedFromRoot must not leak token.
	if err := os.Remove(badFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(badFile, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = NewStore(dir, func() config.Config { return cfg })
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("non-regular token file error must not leak token: %v", err)
	}

	root, oerr := os.OpenRoot(tokensDir)
	if oerr != nil {
		t.Fatal(oerr)
	}
	defer root.Close()
	_, rerr := readBoundedFromRoot(root, "Zyxwvutsrqponmlkjihgfedcba987654.json", maxTokenFileBytes)
	if rerr == nil || strings.Contains(rerr.Error(), "Zyxwvutsrqponmlkjihgfedcba987654") {
		t.Fatalf("missing token file Lstat error must not leak token: %v", rerr)
	}
	if !errors.Is(rerr, os.ErrNotExist) {
		t.Fatalf("sanitized error must preserve errors.Is(os.ErrNotExist): %v", rerr)
	}
	for e := rerr; e != nil; e = errors.Unwrap(e) {
		if strings.Contains(e.Error(), "Zyxwvutsrqponmlkjihgfedcba987654") {
			t.Fatalf("unwrap chain leaks token: %v", e)
		}
	}
	var pe *os.PathError
	if errors.As(rerr, &pe) && strings.Contains(pe.Path, "Zyxwvutsrqponmlkjihgfedcba987654") {
		t.Fatalf("PathError.Path leaks token: %s", pe.Path)
	}
}
