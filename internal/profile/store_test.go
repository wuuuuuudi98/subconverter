package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"subconverter/internal/config"
	"subconverter/internal/model"
)

func baseTestConfig() config.Config {
	return config.Config{
		ExpertEnabled:             true,
		ExpertSelfRegister:        true,
		ExpertIPRateLimit:         true,
		ExpertMaxProfilesPerSpace: 5,
		ExpertMaxSpaces:           200,
		ExpertExpireEnabled:       true,
		ExpertExpireDays:          90,
		ExpertAllowStaticNodes:    true,
		ExpertCacheMode:           "memory",
		ExpertCacheTTLSec:         300,
	}
}

func newTestStore(t *testing.T, dir string, cfgPtr *config.Config) *Store {
	t.Helper()
	if dir == "" {
		dir = filepath.Join(t.TempDir(), "profiles")
	}
	s, err := NewStore(dir, func() config.Config { return *cfgPtr })
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func validInput(name string) ProfileInput {
	return ProfileInput{
		Name:   name,
		URLs:   []string{"https://example.com/sub?token=1"},
		Target: "mihomo",
	}
}

func TestSpaceKeyAndTokenGenerators(t *testing.T) {
	keyRe := regexp.MustCompile(`^SC-[2-9A-HJ-NP-Z]{5}(-[2-9A-HJ-NP-Z]{5}){4}$`)
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		k, err := GenerateSpaceKey()
		if err != nil {
			t.Fatal(err)
		}
		if !keyRe.MatchString(k) {
			t.Fatalf("bad space key format %q", k)
		}
		if seen[k] {
			t.Fatalf("duplicate space key %q", k)
		}
		seen[k] = true
		if len(HashSpaceKey(k)) != 64 || HashSpaceKey("  "+strings.ToLower(k)+" ") != HashSpaceKey(k) {
			t.Fatalf("HashSpaceKey normalization mismatch for %q", k)
		}
		tok, err := GenerateSubToken()
		if err != nil || len(tok) != 32 {
			t.Fatalf("GenerateSubToken: %q %v", tok, err)
		}
		pid, err := GenerateProfileID()
		if err != nil || len(pid) != 27 || !strings.HasPrefix(pid, "pf_") {
			t.Fatalf("GenerateProfileID: %q %v", pid, err)
		}
	}
}

func TestSpaceAuthSelfRegisterAndQuotas(t *testing.T) {
	cfg := baseTestConfig()
	cfg.ExpertMaxProfilesPerSpace = 2
	cfg.ExpertMaxSpaces = 3
	s := newTestStore(t, "", &cfg)

	sp1, key1, err := s.CreateSpace("alpha", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sp1.IssuedBy != "self" || sp1.OwnerID != HashSpaceKey(key1) {
		t.Fatalf("unexpected space: %+v", sp1)
	}
	gotSp, effMax, err := s.AuthenticateSpace("  " + strings.ToLower(key1) + "  ")
	if err != nil || gotSp.OwnerID != sp1.OwnerID || effMax != 2 {
		t.Fatalf("AuthenticateSpace: %+v max=%d err=%v", gotSp, effMax, err)
	}
	if _, _, err := s.AuthenticateSpace("SC-WRONG"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}

	spCustom, customKey, err := s.CreateSpace("custom", true, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, max, err := s.AuthenticateSpace(customKey); err != nil || max != 1 {
		t.Fatalf("custom max: %d %v", max, err)
	}

	for i := 0; i < 2; i++ {
		if _, err := s.CreateProfile(sp1.OwnerID, validInput(fmt.Sprintf("p%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateProfile(sp1.OwnerID, validInput("overflow")); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("want ErrQuotaExceeded, got %v", err)
	}
	if _, err := s.CreateProfile(spCustom.OwnerID, validInput("c1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateProfile(spCustom.OwnerID, validInput("c2")); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("custom quota: want ErrQuotaExceeded, got %v", err)
	}

	if _, _, err := s.CreateSpace("third-admin", true, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateSpace("fourth", false, 0); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("space total limit: want ErrQuotaExceeded, got %v", err)
	}

	cfg.ExpertSelfRegister = false
	if _, _, err := s.CreateSpace("self", false, 0); !errors.Is(err, ErrSelfRegisterDisabled) {
		t.Fatalf("want ErrSelfRegisterDisabled, got %v", err)
	}

	cfg.ExpertEnabled = false
	if s.Capabilities().Enabled {
		t.Fatal("Capabilities should reflect disabled state")
	}
	if _, _, err := s.AuthenticateSpace(key1); !errors.Is(err, ErrDisabled) {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

func TestCrossSpaceIsolationAndProfileValidation(t *testing.T) {
	cfg := baseTestConfig()
	s := newTestStore(t, "", &cfg)
	spA, _, _ := s.CreateSpace("A", false, 0)
	spB, _, _ := s.CreateSpace("B", false, 0)

	pA, err := s.CreateProfile(spA.OwnerID, validInput("a1"))
	if err != nil {
		t.Fatal(err)
	}
	if !pA.Strict {
		t.Fatal("Strict should default to true")
	}
	if _, err := s.GetProfile(spB.OwnerID, pA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-space GetProfile: %v", err)
	}
	if _, err := s.UpdateProfile(spB.OwnerID, pA.ID, validInput("hack")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-space UpdateProfile: %v", err)
	}
	if err := s.DeleteProfile(spB.OwnerID, pA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-space DeleteProfile: %v", err)
	}
	if _, err := s.RotateSubToken(spB.OwnerID, pA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-space RotateSubToken: %v", err)
	}
	if _, err := s.GetProfile("../escape", pA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("traversal ownerID: %v", err)
	}

	tooManyURLs := make([]string, MaxURLsPerProfile+1)
	for i := range tooManyURLs {
		tooManyURLs[i] = "https://example.com/sub"
	}
	badCases := []ProfileInput{
		{Name: "empty", Target: "mihomo"},
		{URLs: []string{"ftp://example.com/sub"}, Target: "mihomo"},
		{URLs: []string{"https://example.com", "not-a-url"}, Target: "mihomo"},
		{URLs: tooManyURLs, Target: "mihomo"},
		{URLs: []string{"https://example.com"}, Options: ProfileOptions{Include: []string{"["}}},
		{URLs: []string{"https://example.com"}, Options: ProfileOptions{Exclude: []string{"("}}},
		{URLs: []string{"https://example.com"}, Options: ProfileOptions{Rename: []string{"[bad@ok"}}},
		{URLs: []string{"https://example.com"}, Options: ProfileOptions{Rename: []string{"missing-at"}}},
		{URLs: []string{"https://example.com"}, Chains: []ChainRuleSpec{{Match: "[", Dialer: "d"}}},
		{URLs: []string{"https://example.com"}, StaticNodes: strings.Repeat("a", MaxStaticNodesBytes+1)},
		{URLs: []string{"https://example.com/" + strings.Repeat("x", MaxProfileJSONBytes)}},
	}
	overRenames := make([]string, MaxRenames+1)
	for i := range overRenames {
		overRenames[i] = "a@b"
	}
	badCases = append(badCases, ProfileInput{URLs: []string{"https://example.com"}, Options: ProfileOptions{Rename: overRenames}})
	overFilters := make([]string, MaxFilters+1)
	for i := range overFilters {
		overFilters[i] = "a"
	}
	badCases = append(badCases, ProfileInput{URLs: []string{"https://example.com"}, Options: ProfileOptions{Include: overFilters}})
	for i, in := range badCases {
		if _, err := s.CreateProfile(spA.OwnerID, in); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("case %d: want ErrInvalidInput, got %v", i, err)
		}
	}

	goodStatic := ProfileInput{StaticNodes: "ss://YWVzLTEyOC1nY206cGFzcw@127.0.0.1:8388#n1", Target: "surge", Options: ProfileOptions{Rename: []string{"^n@node"}}}
	ps, err := s.CreateProfile(spA.OwnerID, goodStatic)
	if err != nil {
		t.Fatalf("valid static profile: %v", err)
	}
	if !strings.Contains(mustJSON(t, ps), "static_nodes") {
		t.Fatal("expected static_nodes serialized")
	}
	cfg.ExpertAllowStaticNodes = false
	if s.Capabilities().AllowStaticNodes {
		t.Fatal("Capabilities.AllowStaticNodes should be false")
	}
	if _, err := s.CreateProfile(spA.OwnerID, goodStatic); !errors.Is(err, ErrStaticNodesDisabled) {
		t.Fatalf("want ErrStaticNodesDisabled on create, got %v", err)
	}
	upd := validInput("upd")
	upd.StaticNodes = goodStatic.StaticNodes
	if _, err := s.UpdateProfile(spA.OwnerID, pA.ID, upd); !errors.Is(err, ErrStaticNodesDisabled) {
		t.Fatalf("want ErrStaticNodesDisabled on update, got %v", err)
	}

	lists, err := s.ListProfiles(spA.OwnerID)
	if err != nil || len(lists) != 2 || !lists[0].HasStatic {
		t.Fatalf("ListProfiles: %+v %v", lists, err)
	}
	adm := s.ListAdminSpaces()
	totalCount := 0
	for i, item := range adm {
		if i > 0 && adm[i-1].LastActiveAt.Before(item.LastActiveAt) {
			t.Fatalf("ListAdminSpaces not sorted by LastActiveAt desc: %+v", adm)
		}
		totalCount += item.ProfileCount
	}
	if len(adm) != 2 || totalCount != 2 {
		t.Fatalf("ListAdminSpaces: %+v", adm)
	}
	for _, raw := range []string{mustJSON(t, adm)} {
		if strings.Contains(raw, "127.0.0.1") || strings.Contains(raw, "example.com") {
			t.Fatalf("admin summary leaked URLs/static nodes: %s", raw)
		}
	}
}

func TestSubTokenRotationAndPersistence(t *testing.T) {
	cfg := baseTestConfig()
	dir := filepath.Join(t.TempDir(), "profiles")
	s := newTestStore(t, dir, &cfg)
	sp, plainKey, _ := s.CreateSpace("persist", false, 0)
	p, err := s.CreateProfile(sp.OwnerID, validInput("p1"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.ResolveBySubToken(p.SubToken); err != nil {
		t.Fatalf("ResolveBySubToken initial: %v", err)
	}
	rot, err := s.RotateSubToken(sp.OwnerID, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rot.SubToken == p.SubToken {
		t.Fatal("RotateSubToken did not change token")
	}
	if _, err := s.ResolveBySubToken(p.SubToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old token still resolves: %v", err)
	}
	if _, err := s.ResolveBySubToken(rot.SubToken); err != nil {
		t.Fatalf("new token failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tokens", p.SubToken+".json")); !os.IsNotExist(err) {
		t.Fatalf("old token file should be removed, err=%v", err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := newTestStore(t, dir, &cfg)
	if _, _, err := s2.AuthenticateSpace(plainKey); err != nil {
		t.Fatalf("reloaded AuthenticateSpace: %v", err)
	}
	got, err := s2.ResolveBySubToken(rot.SubToken)
	if err != nil || got.ID != p.ID {
		t.Fatalf("reloaded ResolveBySubToken: %+v %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "spaces", sp.OwnerID, p.ID+".json")); err != nil {
		t.Fatal("profile file missing")
	}
	if err := s2.DeleteProfile(sp.OwnerID, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.ResolveBySubToken(rot.SubToken); !errors.Is(err, ErrNotFound) {
		t.Fatal("token should not resolve after DeleteProfile")
	}
	if _, err := os.Stat(filepath.Join(dir, "spaces", sp.OwnerID, p.ID+".json")); !os.IsNotExist(err) {
		t.Fatal("profile file should be deleted")
	}
}

func TestStaticNodesSwitchAndDisableResolve(t *testing.T) {
	cfg := baseTestConfig()
	dir := filepath.Join(t.TempDir(), "profiles")
	s := newTestStore(t, dir, &cfg)
	sp, _, _ := s.CreateSpace("", false, 0)
	p, _ := s.CreateProfile(sp.OwnerID, validInput("p"))

	cfg.ExpertEnabled = false
	if _, err := s.ResolveBySubToken(p.SubToken); !errors.Is(err, ErrDisabled) {
		t.Fatalf("ResolveBySubToken should check ExpertEnabled: %v", err)
	}
	cfg.ExpertEnabled = true
	if _, err := s.ResolveBySubToken(p.SubToken); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeSpace(sp.OwnerID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveBySubToken(p.SubToken); !errors.Is(err, ErrNotFound) {
		t.Fatal("revoked space token still resolves")
	}
	if _, err := os.Stat(filepath.Join(dir, "spaces", sp.OwnerID)); !os.IsNotExist(err) {
		t.Fatalf("space dir should be removed: %v", err)
	}
}

func TestCacheModesStaleAndImmediateInvalidation(t *testing.T) {
	cfg := baseTestConfig()
	dir := filepath.Join(t.TempDir(), "profiles")
	s := newTestStore(t, dir, &cfg)
	sp, _, _ := s.CreateSpace("", false, 0)
	p, _ := s.CreateProfile(sp.OwnerID, validInput("p"))
	cacheFile := filepath.Join(dir, "cache", sp.OwnerID, p.ID+".json")

	snap := CachedSnapshot{
		Nodes:     []model.Proxy{{Name: "n1", Server: "1.2.3.4", Port: 8388}},
		URLsHash:  "hash1",
		UserInfo:  "upload=1",
		CachedAt:  time.Now().UTC(),
		FetchedOK: 1,
	}

	// memory mode
	s.PutSnapshot(sp.OwnerID, p.ID, snap)
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Fatal("memory mode must not write disk cache")
	}
	if got, hit, stale := s.GetSnapshot(sp.OwnerID, p.ID, "hash1", false); !hit || stale || got.Nodes[0].Name != "n1" {
		t.Fatalf("memory hit failed: hit=%v stale=%v", hit, stale)
	}
	if _, _, hit := s.GetSnapshot(sp.OwnerID, p.ID, "hash2", false); hit {
		t.Fatal("urlsHash mismatch should miss")
	}
	upd := validInput("p-updated")
	if _, err := s.UpdateProfile(sp.OwnerID, p.ID, upd); err != nil {
		t.Fatal(err)
	}
	if _, _, hit := s.GetSnapshot(sp.OwnerID, p.ID, "hash1", false); hit {
		t.Fatal("UpdateProfile must immediately invalidate cache")
	}

	// disk mode
	cfg.ExpertCacheMode = "disk"
	s.PutSnapshot(sp.OwnerID, p.ID, snap)
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("disk mode should write cache file: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(cacheFile); fi.Mode().Perm() != 0o600 {
			t.Fatalf("cache file perm = %o, want 600", fi.Mode().Perm())
		}
	}
	// Fresh store instance proves data comes from disk, not process memory.
	s2 := newTestStore(t, dir, &cfg)
	if got, hit, stale := s2.GetSnapshot(sp.OwnerID, p.ID, "hash1", false); !hit || stale || got.UserInfo != "upload=1" {
		t.Fatalf("disk cache hit failed: hit=%v stale=%v", hit, stale)
	}

	expired := snap
	expired.CachedAt = time.Now().Add(-2 * time.Hour)
	s2.PutSnapshot(sp.OwnerID, p.ID, expired)
	if _, _, stale := s2.GetSnapshot(sp.OwnerID, p.ID, "hash1", false); stale {
		t.Fatal("unexpected stale on normal lookup")
	}
	if _, hit, stale := s2.GetSnapshot(sp.OwnerID, p.ID, "hash1", false); hit || stale {
		t.Fatal("expired cache should miss when allowStale=false")
	}
	staleSnap, hit, stale := s2.GetSnapshot(sp.OwnerID, p.ID, "hash1", true)
	if !hit || !stale || staleSnap.Nodes[0].Name != "n1" {
		t.Fatalf("stale fallback failed: hit=%v stale=%v", hit, stale)
	}
	if _, _, stale := s2.GetSnapshot(sp.OwnerID, p.ID, "other-hash", true); stale {
		t.Fatal("stale fallback must not serve mismatched URLs hash")
	}
	if _, err := s2.UpdateProfile(sp.OwnerID, p.ID, validInput("invalidate-disk")); err != nil {
		t.Fatal(err)
	}
	if _, hit, stale := s2.GetSnapshot(sp.OwnerID, p.ID, "hash1", true); hit || stale {
		t.Fatal("UpdateProfile must clear expired disk cache too")
	}
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Fatal("disk cache file should be removed after invalidation")
	}

	// off mode: both snapshot and preview cache must be disabled
	cfg.ExpertCacheMode = "off"
	s2.PutSnapshot(sp.OwnerID, p.ID, snap)
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Fatal("off mode must not write cache file")
	}
	s2.PutPreviewCache("h1", snap)
	if _, ok := s2.GetPreviewCache("h1"); ok {
		t.Fatal("preview cache must be disabled when expert_cache_mode=off")
	}

	// Generation-guarded PutSnapshotIfGen rejects stale commit after invalidation
	cfg.ExpertCacheMode = "disk"
	genBefore := s2.SnapshotGen(sp.OwnerID, p.ID)
	s2.InvalidateSnapshot(sp.OwnerID, p.ID)
	if s2.PutSnapshotIfGen(sp.OwnerID, p.ID, genBefore, snap) {
		t.Fatal("stale generation PutSnapshotIfGen must be rejected")
	}
	if _, hit, _ := s2.GetSnapshot(sp.OwnerID, p.ID, "hash1", true); hit {
		t.Fatal("stale PutSnapshotIfGen resurrected invalidated cache")
	}

	// 80 KiB static nodes document must be accepted (aligned with 128 KiB limit)
	largeStatic := strings.Repeat("ss://YWVzLTI1Ni1nY206cHc@a.example.com:8388#n\n", 1800) // ~79 KiB
	inLarge := validInput("large-static")
	inLarge.StaticNodes = largeStatic
	if _, err := s2.UpdateProfile(sp.OwnerID, p.ID, inLarge); err != nil {
		t.Fatalf("80 KiB static_nodes should save cleanly: %v", err)
	}

	// Oversized snapshot is never cached
	big := CachedSnapshot{Nodes: make([]model.Proxy, 200000), URLsHash: "big", CachedAt: time.Now()}
	s2.PutSnapshot(sp.OwnerID, p.ID, big)
	cfg.ExpertCacheMode = "memory"
	s2.PutSnapshot(sp.OwnerID, p.ID, big)
	if _, hit, _ := s2.GetSnapshot(sp.OwnerID, p.ID, "big", false); hit {
		t.Fatal("oversized snapshot should not be cached")
	}
}

func TestPreviewCacheLRUExpiryAndIsolation(t *testing.T) {
	cfg := baseTestConfig()
	s := newTestStore(t, "", &cfg)
	snap := CachedSnapshot{Nodes: []model.Proxy{{Name: "orig"}}, CachedAt: time.Now()}
	s.PutPreviewCache("k", snap)
	got, ok := s.GetPreviewCache("k")
	if !ok {
		t.Fatal("preview miss")
	}
	got.Nodes[0].Name = "mutated"
	again, _ := s.GetPreviewCache("k")
	if again.Nodes[0].Name != "orig" {
		t.Fatal("preview cache leaked caller mutation")
	}

	for i := 0; i < previewCacheMaxEntries; i++ {
		s.PutPreviewCache(fmt.Sprintf("k%02d", i), snap)
	}
	s.GetPreviewCache("k00")
	s.PutPreviewCache("overflow", snap)
	if _, ok := s.GetPreviewCache("k01"); ok {
		t.Fatal("least recently used key should be evicted")
	}
	if _, ok := s.GetPreviewCache("k00"); !ok {
		t.Fatal("recently accessed key should survive eviction")
	}

	old := snap
	old.CachedAt = time.Now().Add(-4 * time.Minute)
	s.PutPreviewCache("expired", old)
	if _, ok := s.GetPreviewCache("expired"); ok {
		t.Fatal("preview entry older than 3 minutes should expire")
	}
}

func TestCleanupExpiredAndForce(t *testing.T) {
	cfg := baseTestConfig()
	cfg.ExpertExpireDays = 30
	dir := filepath.Join(t.TempDir(), "profiles")
	s := newTestStore(t, dir, &cfg)
	fresh, _, _ := s.CreateSpace("fresh", false, 0)
	old, _, _ := s.CreateSpace("old", false, 0)
	_, _ = s.CreateProfile(fresh.OwnerID, validInput("f1"))
	oldP, _ := s.CreateProfile(old.OwnerID, validInput("o1"))
	_, _ = s.CreateProfile(old.OwnerID, validInput("o2"))

	s.mu.Lock()
	spOld := s.spaces[old.OwnerID]
	spOld.LastActiveAt = time.Now().Add(-45 * 24 * time.Hour)
	s.spaces[old.OwnerID] = spOld
	s.mu.Unlock()
	_, ownerRoot, err := s.openOwnerDir(old.OwnerID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSpaceFile(ownerRoot, spOld); err != nil {
		t.Fatal(err)
	}
	ownerRoot.Close()
	cacheDir := filepath.Join(dir, "cache", old.OwnerID)
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, oldP.ID+".json"), []byte(`{"nodes":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s.cacheMu.Lock()
	s.putMemSnapshotLocked(old.OwnerID+"/"+oldP.ID, []byte(`{"nodes":[]}`))
	s.cacheMu.Unlock()

	// Enabled with old space exceeding threshold.
	n, np, err := s.CleanupExpired()
	if err != nil || n != 1 || np != 2 {
		t.Fatalf("CleanupExpired = (%d, %d, %v), want (1, 2, nil)", n, np, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "spaces", old.OwnerID)); !os.IsNotExist(err) {
		t.Fatal("expired space dir should be removed")
	}
	if _, err := os.Stat(cacheDir); !os.IsNotExist(err) {
		t.Fatal("expired space disk cache dir should be removed")
	}
	s.cacheMu.Lock()
	_, memLeft := s.memSnapshots[old.OwnerID+"/"+oldP.ID]
	s.cacheMu.Unlock()
	if memLeft {
		t.Fatal("expired space memory cache entries should be removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "tokens", oldP.SubToken+".json")); !os.IsNotExist(err) {
		t.Fatal("expired profile token file should be removed")
	}
	if _, err := s.ResolveBySubToken(oldP.SubToken); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired token must not resolve")
	}
	if _, err := os.Stat(filepath.Join(dir, "spaces", fresh.OwnerID)); err != nil {
		t.Fatal("fresh space must survive")
	}

	// Disabled automatic cleanup, then force=true manual cleanup.
	old2, _, _ := s.CreateSpace("old2", false, 0)
	s.mu.Lock()
	spOld2 := s.spaces[old2.OwnerID]
	spOld2.LastActiveAt = time.Now().Add(-100 * 24 * time.Hour)
	s.spaces[old2.OwnerID] = spOld2
	s.mu.Unlock()
	cfg.ExpertExpireEnabled = false
	if n, _, err := s.CleanupExpired(); err != nil || n != 0 {
		t.Fatalf("disabled expiry should remove 0, got %d %v", n, err)
	}
	if n, _, err := s.CleanupExpired(true); err != nil || n != 1 {
		t.Fatalf("force cleanup should remove expired space, got %d %v", n, err)
	}
}

func TestRateLimiterSwitchAndBuckets(t *testing.T) {
	cfg := baseTestConfig()
	cfg.ExpertIPRateLimit = false
	rl := NewRateLimiter(func() config.Config { return cfg })
	for i := 0; i < 100; i++ {
		if !rl.Allow("1.1.1.1", "create_space") {
			t.Fatal("limiter must allow everything when disabled")
		}
	}
	cfg.ExpertIPRateLimit = true
	for i := 0; i < 3; i++ {
		if !rl.Allow("1.1.1.1", "create_space") {
			t.Fatalf("create_space attempt %d should pass", i+1)
		}
	}
	if rl.Allow("1.1.1.1", "create_space") {
		t.Fatal("4th create_space should be limited")
	}
	if !rl.Allow("1.1.1.2", "create_space") {
		t.Fatal("different IP should have independent quota")
	}
	if !rl.Allow("1.1.1.1", "preview") {
		t.Fatal("different bucket should have independent quota")
	}
	for i := 0; i < 20; i++ {
		if !rl.Allow("2.2.2.2", "write_profile") {
			t.Fatalf("write_profile %d should pass", i+1)
		}
	}
	if rl.Allow("2.2.2.2", "write_profile") {
		t.Fatal("21st write_profile should be limited")
	}
	for i := 0; i < 10; i++ {
		if !rl.Allow("3.3.3.3", "auth_fail") {
			t.Fatal("auth_fail within limit")
		}
	}
	if rl.Allow("3.3.3.3", "auth_fail") {
		t.Fatal("11th auth_fail should be limited")
	}

	// Window expiry allows requests again.
	rl.mu.Lock()
	w := rl.windows["create_space\x001.1.1.1"]
	w.resetAt = time.Now().Add(-time.Second)
	rl.windows["create_space\x001.1.1.1"] = w
	rl.mu.Unlock()
	if !rl.Allow("1.1.1.1", "create_space") {
		t.Fatal("expired window should be recycled")
	}

	cfg.ExpertIPRateLimit = false
	if !rl.Allow("1.1.1.1", "create_space") {
		t.Fatal("hot disable should immediately allow")
	}
}

func TestOSRootBoundariesAndStartupRejection(t *testing.T) {
	cfg := baseTestConfig()
	dir := filepath.Join(t.TempDir(), "profiles")
	s := newTestStore(t, dir, &cfg)
	sp, _, _ := s.CreateSpace("", false, 0)
	p, _ := s.CreateProfile(sp.OwnerID, validInput("p"))

	// Path traversal identifiers are rejected without touching outside files.
	if _, err := s.GetProfile(sp.OwnerID, "../"+p.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("traversal profileID: %v", err)
	}
	if _, err := s.RotateSubToken("../../etc", "passwd"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("traversal ownerID: %v", err)
	}
	if _, err := s.ResolveBySubToken("../../tokens/x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("traversal token: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Oversized profile file on disk must cause startup scan to fail.
	oversizedName := "pf_0123456789abcdef01234567.json"
	oversizedPath := filepath.Join(dir, "spaces", sp.OwnerID, oversizedName)
	if err := os.WriteFile(oversizedPath, make([]byte, MaxProfileJSONBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(dir, func() config.Config { return cfg }); err == nil {
		t.Fatal("NewStore should reject oversized profile file")
	}
	_ = os.Remove(oversizedPath)

	// Symlinked profile file must be rejected by startup scan.
	linkPath := filepath.Join(dir, "spaces", sp.OwnerID, "pf_aaaaaaaaaaaaaaaaaaaaaaaa.json")
	outsideFile := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outsideFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Logf("skipping symlink file assertion: %v", err)
	} else {
		if _, err := NewStore(dir, func() config.Config { return cfg }); err == nil {
			t.Fatal("NewStore should reject symlink profile file")
		}
		_ = os.Remove(linkPath)
	}

	// Symlinked store root itself must be rejected.
	rootLink := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(dir, rootLink); err == nil {
		if _, err := NewStore(rootLink, func() config.Config { return cfg }); err == nil {
			t.Fatal("NewStore should reject symlink root")
		}
	} else {
		t.Logf("symlink root creation unavailable: %v", err)
	}

	// Symlinked cache owner directory must never write outside the root.
	s = newTestStore(t, dir, &cfg)
	cacheOwnerLink := filepath.Join(dir, "cache", sp.OwnerID)
	_ = os.RemoveAll(cacheOwnerLink)
	outsideDir := t.TempDir()
	if err := os.Symlink(outsideDir, cacheOwnerLink); err != nil {
		t.Logf("skipping cache symlink boundary test: %v", err)
	} else {
		cfg.ExpertCacheMode = "disk"
		s.PutSnapshot(sp.OwnerID, p.ID, CachedSnapshot{URLsHash: "h", CachedAt: time.Now()})
		entries, err := os.ReadDir(outsideDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("cache escaped root through symlink: entries=%v err=%v", entries, err)
		}
		if _, hit, _ := s.GetSnapshot(sp.OwnerID, p.ID, "h", false); hit {
			t.Fatal("cache read through symlink dir should miss")
		}
		s.InvalidateSnapshot(sp.OwnerID, p.ID)
		if err := s.RevokeSpace(sp.OwnerID); err != nil {
			t.Fatalf("RevokeSpace with symlinked cache dir: %v", err)
		}
		if _, err := os.Stat(outsideDir); err != nil {
			t.Fatalf("outside target directory was deleted: %v", err)
		}
	}
}

func TestConcurrentAccessSmoke(t *testing.T) {
	cfg := baseTestConfig()
	s := newTestStore(t, "", &cfg)
	sp, _, _ := s.CreateSpace("", false, 0)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				p, err := s.CreateProfile(sp.OwnerID, validInput(fmt.Sprintf("g%d-%d", g, i)))
				if err != nil {
					continue
				}
				_, _ = s.GetProfile(sp.OwnerID, p.ID)
				s.PutSnapshot(sp.OwnerID, p.ID, CachedSnapshot{Nodes: []model.Proxy{{Name: p.Name}}, URLsHash: "h", CachedAt: time.Now()})
				_, _, _ = s.GetSnapshot(sp.OwnerID, p.ID, "h", true)
				_, _ = s.ResolveBySubToken(p.SubToken)
				if i%2 == 0 {
					_, _ = s.UpdateProfile(sp.OwnerID, p.ID, validInput("u"))
				}
				_ = s.DeleteProfile(sp.OwnerID, p.ID)
			}
		}(g)
	}
	wg.Wait()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReviewRound2StoreGenRevokeAndLargeStaticNodes(t *testing.T) {
	dir := t.TempDir()
	cfg := baseTestConfig()
	cfg.ExpertCacheMode = "disk"
	s := newTestStore(t, dir, &cfg)

	sp, _, err := s.CreateSpace("r2", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.CreateProfile(sp.OwnerID, validInput("plan1"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. ResolveBySubTokenWithGen binds generation atomically to profile read:
	// an update after resolve must reject PutSnapshotIfGen with the resolved gen.
	resolved, gen, err := s.ResolveBySubTokenWithGen(p.SubToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateProfile(sp.OwnerID, p.ID, validInput("plan1-v2")); err != nil {
		t.Fatal(err)
	}
	if s.PutSnapshotIfGen(resolved.OwnerID, resolved.ID, gen, CachedSnapshot{
		Nodes:    []model.Proxy{{Name: "stale"}},
		URLsHash: "h1",
		CachedAt: time.Now().UTC(),
	}) {
		t.Fatal("PutSnapshotIfGen must reject commit using generation resolved before UpdateProfile")
	}

	// 2. First fetch resolves before RevokeSpace -> RevokeSpace -> PutSnapshotIfGen must NOT recreate cache on disk.
	p2, err := s.CreateProfile(sp.OwnerID, validInput("plan2"))
	if err != nil {
		t.Fatal(err)
	}
	res2, gen2, err := s.ResolveBySubTokenWithGen(p2.SubToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeSpace(sp.OwnerID); err != nil {
		t.Fatal(err)
	}
	if s.PutSnapshotIfGen(res2.OwnerID, res2.ID, gen2, CachedSnapshot{
		Nodes:    []model.Proxy{{Name: "ghost"}},
		URLsHash: "h2",
		CachedAt: time.Now().UTC(),
	}) {
		t.Fatal("PutSnapshotIfGen must reject commit after RevokeSpace")
	}
	cacheFile := filepath.Join(dir, "cache", sp.OwnerID, p2.ID+".json")
	if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
		t.Fatalf("revoked space cache file must not be recreated: err=%v", err)
	}

	// 3. 127,572-byte static_nodes document containing &, <, > must persist cleanly without HTML-escape bloat.
	sp2, _, err := s.CreateSpace("r2-static", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	line := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?encryption=none&security=tls&sni=a.example.com&fp=chrome#<n&1>\n"
	bigDoc := strings.Repeat(line, (127572)/len(line))
	if len(bigDoc) > MaxStaticNodesBytes {
		t.Fatalf("test fixture too large: %d", len(bigDoc))
	}
	in := ProfileInput{
		Name:        "big-static",
		StaticNodes: bigDoc,
		Target:      "mihomo",
	}
	saved, err := s.CreateProfile(sp2.OwnerID, in)
	if err != nil {
		t.Fatalf("CreateProfile with ~128 KiB HTML-char static_nodes failed: %v", err)
	}
	got, err := s.GetProfile(sp2.OwnerID, saved.ID)
	if err != nil || got.StaticNodes != bigDoc {
		t.Fatalf("persisted big static_nodes mismatch: err=%v len=%d want=%d", err, len(got.StaticNodes), len(bigDoc))
	}
}

func TestProfileModulesAndNamedChainPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profiles")
	cfg := baseTestConfig()
	s := newTestStore(t, dir, &cfg)
	sp, _, err := s.CreateSpace("mod-space", false, 0)
	if err != nil {
		t.Fatal(err)
	}

	in := ProfileInput{
		Name:        "modular-plan",
		StaticNodes: "ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#HK-1\nss://YWVzLTEyOC1nY206cGFzcw@5.6.7.8:8388#US-1",
		Target:      "mihomo",
		Template:    "balanced",
		Chains: []ChainRuleSpec{
			{Name: "美国住宅链", Match: "US-1", Dialer: "HK-1"},
		},
		Modules: &ProfileModules{
			DNS: "enable: true\nnameserver:\n  - 1.1.1.1\n",
			Groups: []ProxyGroupSpec{
				{Name: "CustomRelay", Type: "select", Members: []string{"HK-1"}},
				{Name: "Main", Type: "url-test", Members: []string{"CustomRelay", "美国住宅链", "{{ALL_NODES}}", "DIRECT"}, URL: "http://www.gstatic.com/generate_204", Interval: 300, Tolerance: 50},
			},
			Rules: []RoutingRuleSpec{
				{Type: "DOMAIN-SUFFIX", Value: "openai.com", Policy: "Main"},
				{Type: "IP-CIDR", Value: "10.0.0.0/8", Policy: "DIRECT", NoResolve: true},
				{Type: "MATCH", Policy: "Main"},
			},
		},
	}
	saved, err := s.CreateProfile(sp.OwnerID, in)
	if err != nil {
		t.Fatalf("CreateProfile with Modules failed: %v", err)
	}
	if saved.Modules == nil || len(saved.Modules.Groups) != 2 || len(saved.Modules.Rules) != 3 || saved.Chains[0].Name != "美国住宅链" {
		t.Fatalf("saved Modules/Chain mismatch: %+v", saved)
	}

	// Mutating caller returned copy must not affect stored profile.
	saved.Modules.Groups[0].Members[0] = "MUTATED"
	got, err := s.GetProfile(sp.OwnerID, saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Modules == nil || got.Modules.Groups[0].Members[0] != "HK-1" {
		t.Fatalf("clone isolation failed on Modules.Groups: %+v", got.Modules)
	}

	// Reload from disk and verify full Modules + named chain round-trip.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := newTestStore(t, dir, &cfg)
	reloaded, err := s2.GetProfile(sp.OwnerID, saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Modules == nil || reloaded.Modules.DNS != strings.TrimSpace(in.Modules.DNS) ||
		len(reloaded.Modules.Groups) != 2 || len(reloaded.Modules.Rules) != 3 ||
		reloaded.Chains[0].Name != "美国住宅链" {
		t.Fatalf("reloaded Modules/Chain mismatch: %+v", reloaded)
	}

	// Validation rejections for bad Modules & ChainRuleSpec.Name.
	badInputs := []ProfileInput{
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{DNS: strings.Repeat("a", MaxDNSBytes+1)},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{Groups: []ProxyGroupSpec{{Name: "", Type: "select", Members: []string{"HK-1"}}}},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{Groups: []ProxyGroupSpec{{Name: "Empty", Type: "select", Members: nil}}},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{Groups: []ProxyGroupSpec{{Name: "BadType", Type: "relay", Members: []string{"HK-1"}}}},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{Rules: []RoutingRuleSpec{{Type: "DOMAIN", Value: "a.com", Policy: ""}}},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{Rules: []RoutingRuleSpec{{Type: "", Value: "a.com", Policy: "DIRECT"}}},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Chains: []ChainRuleSpec{{Name: "bad\nname", Match: "US-1", Dialer: "HK-1"}},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{Groups: []ProxyGroupSpec{{Name: "Bad,Group", Type: "select", Members: []string{"HK-1"}}}},
		},
		{
			StaticNodes: in.StaticNodes, Target: "mihomo",
			Modules: &ProfileModules{Rules: []RoutingRuleSpec{{Type: "DOMAIN-SUFFIX", Value: "a.com,DIRECT", Policy: "Proxy"}}},
		},
	}
	for i, bad := range badInputs {
		if _, err := s2.CreateProfile(sp.OwnerID, bad); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("bad module input[%d]: want ErrInvalidInput, got %v", i, err)
		}
	}
}
