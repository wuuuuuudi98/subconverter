package profile

import (
	"container/list"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"subconverter/internal/config"
)

const (
	previewCacheTTL        = 3 * time.Minute
	previewCacheMaxEntries = 32
	maxMemSnapshots        = 1024
	maxMemSnapshotBytes    = 128 << 20
	maxPreviewCacheBytes   = 64 << 20
	maxSnapGenEntries      = 32768
)

type previewItem struct {
	key      string
	data     []byte
	cachedAt time.Time
}

type memSnapItem struct {
	key  string
	data []byte
}

func normalizedCacheMode(mode string) string {
	switch m := strings.ToLower(strings.TrimSpace(mode)); m {
	case "memory", "disk", "off":
		return m
	}
	return config.DefaultExpertCacheMode
}

func cacheTTL(cfg config.Config) time.Duration {
	sec := cfg.ExpertCacheTTLSec
	if sec <= 0 {
		sec = config.DefaultExpertCacheTTLSec
	}
	return time.Duration(sec) * time.Second
}

func (s *Store) GetSnapshot(ownerID, profileID, urlsHash string, allowStale bool) (snap CachedSnapshot, hit bool, stale bool) {
	cfg := s.config()
	mode := normalizedCacheMode(cfg.ExpertCacheMode)
	if mode == "off" || !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return CachedSnapshot{}, false, false
	}
	ttl := cacheTTL(cfg)

	if mode == "memory" {
		s.cacheMu.Lock()
		data, ok := s.memSnapshotDataLocked(ownerID + "/" + profileID)
		s.cacheMu.Unlock()
		if !ok || json.Unmarshal(data, &snap) != nil {
			return CachedSnapshot{}, false, false
		}
		if snap.URLsHash != urlsHash {
			return CachedSnapshot{}, false, false
		}
		if time.Since(snap.CachedAt) > ttl {
			return CachedSnapshot{}, false, false
		}
		return snap, true, false
	}

	cacheRoot, ownerRoot, err := s.cacheDirFor(ownerID, false)
	if err != nil {
		return CachedSnapshot{}, false, false
	}
	defer cacheRoot.Close()
	defer ownerRoot.Close()
	data, err := readBoundedFromRoot(ownerRoot, profileID+".json", MaxCacheBytes)
	if err != nil {
		return CachedSnapshot{}, false, false
	}
	if json.Unmarshal(data, &snap) != nil {
		return CachedSnapshot{}, false, false
	}
	if snap.URLsHash != urlsHash {
		return CachedSnapshot{}, false, false
	}
	if time.Since(snap.CachedAt) > ttl {
		if allowStale {
			return snap, true, true
		}
		return CachedSnapshot{}, false, false
	}
	return snap, true, false
}

func (s *Store) effectiveSnapGenLocked(key string) uint64 {
	if g, ok := s.snapGen[key]; ok {
		return g
	}
	return s.snapGenFloor
}

func (s *Store) SnapshotGen(ownerID, profileID string) uint64 {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	return s.effectiveSnapGenLocked(ownerID + "/" + profileID)
}

func (s *Store) PutSnapshot(ownerID, profileID string, snap CachedSnapshot) {
	gen := s.SnapshotGen(ownerID, profileID)
	s.PutSnapshotIfGen(ownerID, profileID, gen, snap)
}

func (s *Store) PutSnapshotIfGen(ownerID, profileID string, expectedGen uint64, snap CachedSnapshot) bool {
	mode := normalizedCacheMode(s.config().ExpertCacheMode)
	if mode == "off" || !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return false
	}
	if snap.CachedAt.IsZero() {
		snap.CachedAt = time.Now().UTC()
	}
	data, err := json.Marshal(snap)
	if err != nil || len(data) > MaxCacheBytes {
		return false
	}
	key := ownerID + "/" + profileID

	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, spOK := s.spaces[ownerID]; !spOK {
		return false
	}
	if _, profOK := s.profiles[ownerID][profileID]; !profOK {
		return false
	}

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.effectiveSnapGenLocked(key) != expectedGen {
		return false
	}
	if mode == "memory" {
		s.putMemSnapshotLocked(key, data)
		return true
	}

	cacheRoot, ownerRoot, err := s.cacheDirFor(ownerID, true)
	if err != nil {
		return false
	}
	defer cacheRoot.Close()
	defer ownerRoot.Close()
	return writeFileAtomicInRoot(ownerRoot, profileID+".json", data) == nil
}

func (s *Store) memSnapshotDataLocked(key string) ([]byte, bool) {
	if s.memSnapshots == nil || s.memOrder == nil {
		return nil, false
	}
	el, ok := s.memSnapshots[key]
	if !ok {
		return nil, false
	}
	s.memOrder.MoveToFront(el)
	data := el.Value.(memSnapItem).data
	return append([]byte(nil), data...), true
}

func (s *Store) putMemSnapshotLocked(key string, data []byte) {
	s.putMemSnapshotBudgetLocked(key, data, maxMemSnapshots, maxMemSnapshotBytes)
}

func (s *Store) putMemSnapshotBudgetLocked(key string, data []byte, maxEntries int, maxBytes int64) {
	if s.memSnapshots == nil {
		s.memSnapshots = make(map[string]*list.Element)
	}
	if s.memOrder == nil {
		s.memOrder = list.New()
	}
	cp := append([]byte(nil), data...)
	if el, ok := s.memSnapshots[key]; ok {
		old := el.Value.(memSnapItem).data
		s.memBytes += int64(len(cp) - len(old))
		el.Value = memSnapItem{key: key, data: cp}
		s.memOrder.MoveToFront(el)
	} else {
		s.memSnapshots[key] = s.memOrder.PushFront(memSnapItem{key: key, data: cp})
		s.memBytes += int64(len(cp))
	}
	for e := s.memOrder.Back(); e != nil && (s.memOrder.Len() > maxEntries || s.memBytes > maxBytes); e = s.memOrder.Back() {
		item := e.Value.(memSnapItem)
		s.memOrder.Remove(e)
		delete(s.memSnapshots, item.key)
		s.memBytes -= int64(len(item.data))
	}
}

func (s *Store) deleteMemSnapshotLocked(key string) {
	if s.memSnapshots == nil {
		return
	}
	if el, ok := s.memSnapshots[key]; ok {
		item := el.Value.(memSnapItem)
		s.memBytes -= int64(len(item.data))
		if s.memOrder != nil {
			s.memOrder.Remove(el)
		}
		delete(s.memSnapshots, key)
	}
}

func (s *Store) pruneSnapGenLocked() {
	if len(s.snapGen) <= maxSnapGenEntries {
		return
	}
	removeCount := len(s.snapGen) - maxSnapGenEntries/2
	type kv struct {
		k string
		g uint64
	}
	pairs := make([]kv, 0, len(s.snapGen))
	for k, g := range s.snapGen {
		pairs = append(pairs, kv{k, g})
	}
	slices.SortFunc(pairs, func(a, b kv) int {
		if a.g != b.g {
			if a.g < b.g {
				return -1
			}
			return 1
		}
		return strings.Compare(a.k, b.k)
	})
	var maxPruned uint64
	for i := 0; i < removeCount; i++ {
		g := pairs[i].g
		delete(s.snapGen, pairs[i].k)
		if g > maxPruned {
			maxPruned = g
		}
	}
	if nextFloor := maxPruned + 1; nextFloor > s.snapGenFloor {
		s.snapGenFloor = nextFloor
	}
}

func (s *Store) InvalidateSnapshot(ownerID, profileID string) {
	if !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return
	}
	key := ownerID + "/" + profileID
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.snapGen[key] = s.effectiveSnapGenLocked(key) + 1
	s.pruneSnapGenLocked()
	s.deleteMemSnapshotLocked(key)

	cacheRoot, ownerRoot, err := s.cacheDirFor(ownerID, false)
	if err != nil {
		return
	}
	defer cacheRoot.Close()
	defer ownerRoot.Close()
	_ = ownerRoot.Remove(profileID + ".json")
}

func (s *Store) GetPreviewCache(urlsHash string) (CachedSnapshot, bool) {
	if normalizedCacheMode(s.config().ExpertCacheMode) == "off" {
		return CachedSnapshot{}, false
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	el, ok := s.previewMap[urlsHash]
	if !ok {
		return CachedSnapshot{}, false
	}
	item := el.Value.(previewItem)
	if time.Since(item.cachedAt) > previewCacheTTL {
		s.previewList.Remove(el)
		delete(s.previewMap, urlsHash)
		return CachedSnapshot{}, false
	}
	var snap CachedSnapshot
	if json.Unmarshal(item.data, &snap) != nil {
		s.previewList.Remove(el)
		delete(s.previewMap, urlsHash)
		return CachedSnapshot{}, false
	}
	s.previewList.MoveToFront(el)
	return snap, true
}

func (s *Store) PutPreviewCache(urlsHash string, snap CachedSnapshot) {
	if normalizedCacheMode(s.config().ExpertCacheMode) == "off" {
		return
	}
	if snap.CachedAt.IsZero() {
		snap.CachedAt = time.Now().UTC()
	}
	data, err := json.Marshal(snap)
	if err != nil || len(data) > MaxCacheBytes {
		return
	}
	item := previewItem{key: urlsHash, data: data, cachedAt: snap.CachedAt}

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.previewList == nil {
		s.previewList = list.New()
	}
	if s.previewMap == nil {
		s.previewMap = make(map[string]*list.Element)
	}
	if el, ok := s.previewMap[urlsHash]; ok {
		el.Value = item
		s.previewList.MoveToFront(el)
	} else {
		s.previewMap[urlsHash] = s.previewList.PushFront(item)
	}
	now := time.Now()
	previewBytes := int64(0)
	for _, el := range s.previewMap {
		previewBytes += int64(len(el.Value.(previewItem).data))
	}
	for e := s.previewList.Back(); e != nil; {
		prev := e.Prev()
		v := e.Value.(previewItem)
		if now.Sub(v.cachedAt) > previewCacheTTL || s.previewList.Len() > previewCacheMaxEntries || previewBytes > maxPreviewCacheBytes {
			s.previewList.Remove(e)
			delete(s.previewMap, v.key)
			previewBytes -= int64(len(v.data))
		}
		e = prev
	}
}
