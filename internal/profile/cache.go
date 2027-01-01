package profile

import (
	"container/list"
	"encoding/json"
	"strings"
	"time"

	"subconverter/internal/config"
)

const (
	previewCacheTTL        = 3 * time.Minute
	previewCacheMaxEntries = 32
	maxMemSnapshots        = 1024
)

type previewItem struct {
	key      string
	data     []byte
	cachedAt time.Time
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
		data, ok := s.memSnapshots[ownerID+"/"+profileID]
		s.cacheMu.Unlock()
		if !ok || json.Unmarshal(data, &snap) != nil {
			return CachedSnapshot{}, false, false
		}
		if snap.URLsHash != "" && snap.URLsHash != urlsHash {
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
	if snap.URLsHash != "" && snap.URLsHash != urlsHash {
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

func (s *Store) SnapshotGen(ownerID, profileID string) uint64 {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	return s.snapGen[ownerID+"/"+profileID]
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
	if s.snapGen[key] != expectedGen {
		return false
	}
	if mode == "memory" {
		if len(s.memSnapshots) >= maxMemSnapshots {
			for k := range s.memSnapshots {
				delete(s.memSnapshots, k)
				if len(s.memSnapshots) < maxMemSnapshots/2 {
					break
				}
			}
		}
		s.memSnapshots[key] = append([]byte(nil), data...)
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

func (s *Store) InvalidateSnapshot(ownerID, profileID string) {
	if !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return
	}
	key := ownerID + "/" + profileID
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.snapGen[key]++
	delete(s.memSnapshots, key)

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
	for e := s.previewList.Back(); e != nil; {
		prev := e.Prev()
		v := e.Value.(previewItem)
		if now.Sub(v.cachedAt) > previewCacheTTL || s.previewList.Len() > previewCacheMaxEntries {
			s.previewList.Remove(e)
			delete(s.previewMap, v.key)
		}
		e = prev
	}
}
