package profile

import (
	"bytes"
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/filter"
)

const (
	touchInterval     = time.Minute
	maxSpaceFileBytes = 64 << 10
	maxTokenFileBytes = 16 << 10
	maxLabelBytes     = 512
	maxNameBytes      = 512
	maxPatternBytes   = 4096
	maxIntervalSec    = 365 * 86400
)

var (
	ownerIDRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	profileIDRe = regexp.MustCompile(`^pf_[0-9a-f]{24}$`)
	subTokenRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

	errUnsafePath = errors.New("unsafe profile storage path")
)

type Store struct {
	dir    string
	rootMu sync.RWMutex
	root   *os.Root
	cfgFn  func() config.Config

	mu       sync.RWMutex
	closed   bool
	spaces   map[string]Space
	profiles map[string]map[string]Profile
	tokens   map[string]tokenRecord

	cacheMu      sync.Mutex
	memSnapshots map[string]*list.Element
	memOrder     *list.List
	memBytes     int64
	snapGen      map[string]uint64
	snapGenFloor uint64
	previewList  *list.List
	previewMap   map[string]*list.Element
}

func (s *Store) config() config.Config {
	if s.cfgFn == nil {
		return config.Config{}
	}
	return s.cfgFn()
}

func NewStore(dir string, cfgFn func() config.Config) (*Store, error) {
	if cfgFn == nil {
		cfgFn = func() config.Config { return config.Config{} }
	}
	dir = strings.TrimSpace(dir)
	if dir == "" {
		dir = strings.TrimSpace(cfgFn().ProfileDir)
		if dir == "" {
			dir = config.DefaultProfileDir
		}
	}
	root, err := openStoreRoot(dir, false)
	if err != nil {
		return nil, err
	}
	s := &Store{
		dir:          dir,
		root:         root,
		cfgFn:        cfgFn,
		spaces:       make(map[string]Space),
		profiles:     make(map[string]map[string]Profile),
		tokens:       make(map[string]tokenRecord),
		memSnapshots: make(map[string]*list.Element),
		memOrder:     list.New(),
		snapGen:      make(map[string]uint64),
		previewMap:   make(map[string]*list.Element),
	}
	s.previewList = list.New()
	if root != nil {
		if err := s.scanDisk(); err != nil {
			_ = root.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) ensureRootLocked() (*os.Root, error) {
	if s.closed {
		return nil, errUnsafePath
	}
	return s.getRoot(true)
}

func (s *Store) getRoot(create bool) (*os.Root, error) {
	s.rootMu.RLock()
	if s.root != nil || !create {
		r := s.root
		s.rootMu.RUnlock()
		if r == nil {
			return nil, os.ErrNotExist
		}
		return r, nil
	}
	s.rootMu.RUnlock()

	s.rootMu.Lock()
	defer s.rootMu.Unlock()
	if s.root != nil {
		return s.root, nil
	}
	r, err := openStoreRoot(s.dir, true)
	if err != nil {
		return nil, err
	}
	s.root = r
	return r, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.rootMu.Lock()
	defer s.rootMu.Unlock()
	if s.root == nil {
		return nil
	}
	err := s.root.Close()
	s.root = nil
	return err
}

func (s *Store) Capabilities() Capabilities {
	cfg := s.config()
	maxPerSpace := cfg.ExpertMaxProfilesPerSpace
	if maxPerSpace <= 0 {
		maxPerSpace = config.DefaultExpertMaxProfilesPerSpace
	}
	return Capabilities{
		Enabled:             cfg.ExpertEnabled,
		SelfRegister:        cfg.ExpertSelfRegister,
		AllowStaticNodes:    cfg.ExpertAllowStaticNodes,
		MaxProfilesPerSpace: maxPerSpace,
		CacheMode:           normalizedCacheMode(cfg.ExpertCacheMode),
	}
}

func (s *Store) CreateSpace(label string, issuedByAdmin bool, customMaxProfiles int) (Space, string, error) {
	cfg := s.config()
	if !cfg.ExpertEnabled {
		return Space{}, "", ErrDisabled
	}
	if !issuedByAdmin && !cfg.ExpertSelfRegister {
		return Space{}, "", ErrSelfRegisterDisabled
	}
	label = strings.TrimSpace(label)
	if len(label) > maxLabelBytes || customMaxProfiles < 0 {
		return Space{}, "", ErrInvalidInput
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Space{}, "", errUnsafePath
	}
	maxSpaces := cfg.ExpertMaxSpaces
	limit := maxSpaces
	if !issuedByAdmin && maxSpaces >= 10 {
		limit = maxSpaces - maxSpaces/10
	}
	if limit > 0 && len(s.spaces) >= limit {
		return Space{}, "", ErrQuotaExceeded
	}

	var plainKey string
	var ownerID string
	for attempt := 0; attempt < 5; attempt++ {
		var err error
		plainKey, err = GenerateSpaceKey()
		if err != nil {
			return Space{}, "", err
		}
		ownerID = HashSpaceKey(plainKey)
		if _, exists := s.spaces[ownerID]; !exists {
			break
		}
		ownerID = ""
	}
	if ownerID == "" {
		return Space{}, "", errors.New("failed to generate unique space key")
	}

	now := time.Now().UTC()
	issuedBy := "self"
	if issuedByAdmin {
		issuedBy = "admin"
	}
	sp := Space{
		OwnerID:      ownerID,
		Label:        label,
		IssuedBy:     issuedBy,
		MaxProfiles:  customMaxProfiles,
		CreatedAt:    now,
		LastActiveAt: now,
	}
	spacesRoot, ownerRoot, err := s.openOwnerDir(ownerID, true)
	if err != nil {
		return Space{}, "", err
	}
	defer spacesRoot.Close()
	defer ownerRoot.Close()
	if err := writeSpaceFile(ownerRoot, sp); err != nil {
		return Space{}, "", err
	}
	s.spaces[ownerID] = sp
	s.profiles[ownerID] = make(map[string]Profile)
	return sp, plainKey, nil
}

func (s *Store) AuthenticateSpace(plainKey string) (Space, int, error) {
	cfg := s.config()
	if !cfg.ExpertEnabled {
		return Space{}, 0, ErrDisabled
	}
	plainKey = strings.TrimSpace(plainKey)
	if plainKey == "" {
		return Space{}, 0, ErrUnauthorized
	}
	ownerID := HashSpaceKey(plainKey)

	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.spaces[ownerID]
	if !ok {
		return Space{}, 0, ErrUnauthorized
	}
	now := time.Now().UTC()
	if now.Sub(sp.LastActiveAt) >= touchInterval {
		sp.LastActiveAt = now
		if spacesRoot, ownerRoot, err := s.openOwnerDir(ownerID, true); err == nil {
			if err := writeSpaceFile(ownerRoot, sp); err == nil {
				s.spaces[ownerID] = sp
			}
			ownerRoot.Close()
			spacesRoot.Close()
		}
	}
	return sp, effectiveMaxProfiles(sp, cfg), nil
}

func (s *Store) ListProfiles(ownerID string) ([]ProfileSummary, error) {
	if !s.config().ExpertEnabled {
		return nil, ErrDisabled
	}
	if !ownerIDRe.MatchString(ownerID) {
		return nil, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.spaces[ownerID]; !ok {
		return nil, ErrNotFound
	}
	byID := s.profiles[ownerID]
	out := make([]ProfileSummary, 0, len(byID))
	for _, p := range byID {
		out = append(out, ProfileSummary{
			ID:            p.ID,
			Name:          p.Name,
			SubToken:      p.SubToken,
			Target:        p.Target,
			Ver:           p.Ver,
			Template:      p.Template,
			List:          p.List,
			URLCount:      len(p.URLs),
			HasStatic:     strings.TrimSpace(p.StaticNodes) != "",
			ChainCount:    len(p.Chains),
			UpdatedAt:     p.UpdatedAt,
			LastFetchedAt: p.LastFetchedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, nil
}

func (s *Store) GetProfile(ownerID, profileID string) (Profile, error) {
	if !s.config().ExpertEnabled {
		return Profile{}, ErrDisabled
	}
	if !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return Profile{}, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[ownerID][profileID]
	if !ok || p.OwnerID != ownerID {
		return Profile{}, ErrNotFound
	}
	return cloneProfile(p), nil
}

func (s *Store) CreateProfile(ownerID string, in ProfileInput) (Profile, error) {
	cfg := s.config()
	if !cfg.ExpertEnabled {
		return Profile{}, ErrDisabled
	}
	if !ownerIDRe.MatchString(ownerID) {
		return Profile{}, ErrNotFound
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.spaces[ownerID]
	if !ok {
		return Profile{}, ErrNotFound
	}
	if len(s.profiles[ownerID]) >= effectiveMaxProfiles(sp, cfg) {
		return Profile{}, ErrQuotaExceeded
	}

	now := time.Now().UTC()
	p := Profile{OwnerID: ownerID, CreatedAt: now, UpdatedAt: now}
	if err := applyInput(&p, in, cfg); err != nil {
		return Profile{}, err
	}
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		p.ID, err = GenerateProfileID()
		if err != nil {
			return Profile{}, err
		}
		if _, exists := s.profiles[ownerID][p.ID]; !exists {
			break
		}
		p.ID = ""
	}
	if p.ID == "" {
		return Profile{}, errors.New("failed to generate unique profile id")
	}
	p.SubToken, err = GenerateSubToken()
	if err != nil {
		return Profile{}, err
	}
	data, err := marshalBounded(p, MaxProfileJSONBytes)
	if err != nil {
		return Profile{}, err
	}

	spacesRoot, ownerRoot, err := s.openOwnerDir(ownerID, true)
	if err != nil {
		return Profile{}, err
	}
	defer spacesRoot.Close()
	defer ownerRoot.Close()
	if err := writeFileAtomicInRoot(ownerRoot, p.ID+".json", data); err != nil {
		return Profile{}, err
	}
	tokensRoot, err := openDirInRoot(s.root, "tokens", true)
	if err != nil {
		_ = ownerRoot.Remove(p.ID + ".json")
		return Profile{}, err
	}
	rec := tokenRecord{SubToken: p.SubToken, OwnerID: ownerID, ProfileID: p.ID}
	tokData, _ := json.Marshal(rec)
	if err := writeFileAtomicInRoot(tokensRoot, p.SubToken+".json", tokData); err != nil {
		tokensRoot.Close()
		_ = ownerRoot.Remove(p.ID + ".json")
		return Profile{}, err
	}
	tokensRoot.Close()

	if s.profiles[ownerID] == nil {
		s.profiles[ownerID] = make(map[string]Profile)
	}
	s.profiles[ownerID][p.ID] = p
	s.tokens[p.SubToken] = rec
	return cloneProfile(p), nil
}

func (s *Store) UpdateProfile(ownerID, profileID string, in ProfileInput) (Profile, error) {
	cfg := s.config()
	if !cfg.ExpertEnabled {
		return Profile{}, ErrDisabled
	}
	if !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return Profile{}, ErrNotFound
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.profiles[ownerID][profileID]
	if !ok || prev.OwnerID != ownerID {
		return Profile{}, ErrNotFound
	}
	next := prev
	if err := applyInput(&next, in, cfg); err != nil {
		return Profile{}, err
	}
	next.UpdatedAt = time.Now().UTC()
	data, err := marshalBounded(next, MaxProfileJSONBytes)
	if err != nil {
		return Profile{}, err
	}
	spacesRoot, ownerRoot, err := s.openOwnerDir(ownerID, false)
	if err != nil {
		return Profile{}, err
	}
	defer spacesRoot.Close()
	defer ownerRoot.Close()
	if err := writeFileAtomicInRoot(ownerRoot, next.ID+".json", data); err != nil {
		return Profile{}, err
	}
	s.profiles[ownerID][profileID] = next
	s.InvalidateSnapshot(ownerID, profileID)
	return cloneProfile(next), nil
}

func (s *Store) DeleteProfile(ownerID, profileID string) error {
	if !s.config().ExpertEnabled {
		return ErrDisabled
	}
	if !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.profiles[ownerID][profileID]
	if !ok || p.OwnerID != ownerID {
		return ErrNotFound
	}
	spacesRoot, ownerRoot, err := s.openOwnerDir(ownerID, false)
	if err != nil {
		return err
	}
	if err := ownerRoot.Remove(p.ID + ".json"); err != nil && !os.IsNotExist(err) {
		ownerRoot.Close()
		spacesRoot.Close()
		return err
	}
	ownerRoot.Close()
	spacesRoot.Close()

	if tokensRoot, err := openDirInRoot(s.root, "tokens", false); err == nil {
		_ = tokensRoot.Remove(p.SubToken + ".json")
		tokensRoot.Close()
	}
	delete(s.profiles[ownerID], profileID)
	delete(s.tokens, p.SubToken)
	s.InvalidateSnapshot(ownerID, profileID)
	return nil
}

func (s *Store) RotateSubToken(ownerID, profileID string) (Profile, error) {
	if !s.config().ExpertEnabled {
		return Profile{}, ErrDisabled
	}
	if !ownerIDRe.MatchString(ownerID) || !profileIDRe.MatchString(profileID) {
		return Profile{}, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.profiles[ownerID][profileID]
	if !ok || p.OwnerID != ownerID {
		return Profile{}, ErrNotFound
	}
	newToken, err := GenerateSubToken()
	if err != nil {
		return Profile{}, err
	}
	tokensRoot, err := openDirInRoot(s.root, "tokens", true)
	if err != nil {
		return Profile{}, err
	}
	defer tokensRoot.Close()

	rec := tokenRecord{SubToken: newToken, OwnerID: ownerID, ProfileID: profileID}
	tokData, err := json.Marshal(rec)
	if err != nil {
		return Profile{}, err
	}
	if err := writeFileAtomicInRoot(tokensRoot, newToken+".json", tokData); err != nil {
		return Profile{}, err
	}

	oldToken := p.SubToken
	next := p
	next.SubToken = newToken
	next.UpdatedAt = time.Now().UTC()
	if err := persistProfileInDir(s.root, next); err != nil {
		_ = tokensRoot.Remove(newToken + ".json")
		return Profile{}, err
	}
	_ = tokensRoot.Remove(oldToken + ".json")
	delete(s.tokens, oldToken)
	s.tokens[newToken] = rec
	s.profiles[ownerID][profileID] = next
	return cloneProfile(next), nil
}

func (s *Store) ResolveBySubToken(subToken string) (Profile, error) {
	p, _, err := s.ResolveBySubTokenWithGen(subToken)
	return p, err
}

func (s *Store) ResolveBySubTokenWithGen(subToken string) (Profile, uint64, error) {
	cfg := s.config()
	if !cfg.ExpertEnabled {
		return Profile{}, 0, ErrDisabled
	}
	if !subTokenRe.MatchString(subToken) {
		return Profile{}, 0, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[subToken]
	if !ok {
		return Profile{}, 0, ErrNotFound
	}
	sp, ok := s.spaces[rec.OwnerID]
	if !ok {
		return Profile{}, 0, ErrNotFound
	}
	p, ok := s.profiles[rec.OwnerID][rec.ProfileID]
	if !ok || p.OwnerID != rec.OwnerID || p.SubToken != subToken {
		return Profile{}, 0, ErrNotFound
	}

	now := time.Now().UTC()
	if now.Sub(sp.LastActiveAt) >= touchInterval {
		sp.LastActiveAt = now
		if spacesRoot, ownerRoot, err := s.openOwnerDir(sp.OwnerID, true); err == nil {
			if err := writeSpaceFile(ownerRoot, sp); err == nil {
				s.spaces[sp.OwnerID] = sp
			}
			ownerRoot.Close()
			spacesRoot.Close()
		}
	}
	if p.LastFetchedAt.IsZero() || now.Sub(p.LastFetchedAt) >= touchInterval {
		next := p
		next.LastFetchedAt = now
		if err := persistProfileInDir(s.root, next); err == nil {
			p = next
			s.profiles[sp.OwnerID][p.ID] = next
		}
	}
	s.cacheMu.Lock()
	gen := s.effectiveSnapGenLocked(p.OwnerID + "/" + p.ID)
	s.cacheMu.Unlock()
	return cloneProfile(p), gen, nil
}

func (s *Store) ListAdminSpaces() []AdminSpaceSummary {
	cfg := s.config()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AdminSpaceSummary, 0, len(s.spaces))
	for _, sp := range s.spaces {
		prefix := sp.OwnerID
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		out = append(out, AdminSpaceSummary{
			OwnerID:       sp.OwnerID,
			OwnerIDPrefix: prefix,
			Label:         sp.Label,
			IssuedBy:      sp.IssuedBy,
			ProfileCount:  len(s.profiles[sp.OwnerID]),
			MaxProfiles:   effectiveMaxProfiles(sp, cfg),
			CreatedAt:     sp.CreatedAt,
			LastActiveAt:  sp.LastActiveAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastActiveAt.Equal(out[j].LastActiveAt) {
			return out[i].OwnerID < out[j].OwnerID
		}
		return out[i].LastActiveAt.After(out[j].LastActiveAt)
	})
	return out
}

func (s *Store) RevokeSpace(ownerID string) error {
	if !ownerIDRe.MatchString(ownerID) {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeSpaceLocked(ownerID)
}

func (s *Store) revokeSpaceLocked(ownerID string) error {
	if _, ok := s.spaces[ownerID]; !ok {
		return ErrNotFound
	}
	if s.root != nil {
		spacesRoot, err := openDirInRoot(s.root, "spaces", false)
		if err == nil {
			err = removeTreeInRoot(spacesRoot, ownerID)
			spacesRoot.Close()
			if err != nil && !os.IsNotExist(err) {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}

		if cacheRoot, err := openDirInRoot(s.root, "cache", false); err == nil {
			_ = removeTreeInRoot(cacheRoot, ownerID)
			cacheRoot.Close()
		}
		tokensRoot, _ := openDirInRoot(s.root, "tokens", false)
		for tok, rec := range s.tokens {
			if rec.OwnerID != ownerID {
				continue
			}
			if tokensRoot != nil {
				_ = tokensRoot.Remove(tok + ".json")
			}
			delete(s.tokens, tok)
		}
		if tokensRoot != nil {
			tokensRoot.Close()
		}
	} else {
		for tok, rec := range s.tokens {
			if rec.OwnerID == ownerID {
				delete(s.tokens, tok)
			}
		}
	}

	delete(s.spaces, ownerID)
	delete(s.profiles, ownerID)
	s.cacheMu.Lock()
	prefix := ownerID + "/"
	for k := range s.memSnapshots {
		if strings.HasPrefix(k, prefix) {
			s.deleteMemSnapshotLocked(k)
		}
	}
	for k := range s.snapGen {
		if strings.HasPrefix(k, prefix) {
			s.snapGen[k] = s.effectiveSnapGenLocked(k) + 1
		}
	}
	s.pruneSnapGenLocked()
	s.cacheMu.Unlock()
	return nil
}

func (s *Store) revokeSpaceIfExpired(ownerID string, cutoff time.Time) (bool, int, error) {
	if !ownerIDRe.MatchString(ownerID) {
		return false, 0, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.spaces[ownerID]
	if !ok {
		return false, 0, nil
	}
	last := sp.LastActiveAt
	if last.IsZero() {
		last = sp.CreatedAt
	}
	if !last.Before(cutoff) {
		return false, 0, nil
	}
	count := len(s.profiles[ownerID])
	if err := s.revokeSpaceLocked(ownerID); err != nil {
		return false, 0, err
	}
	return true, count, nil
}

func (s *Store) CleanupExpired(force ...bool) (removedSpaces int, removedProfiles int, err error) {
	cfg := s.config()
	forced := len(force) > 0 && force[0]
	if !cfg.ExpertExpireEnabled && !forced {
		return 0, 0, nil
	}
	days := cfg.ExpertExpireDays
	if days <= 0 {
		days = config.DefaultExpertExpireDays
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)

	s.mu.RLock()
	victims := make([]string, 0)
	for ownerID, sp := range s.spaces {
		last := sp.LastActiveAt
		if last.IsZero() {
			last = sp.CreatedAt
		}
		if last.Before(cutoff) {
			victims = append(victims, ownerID)
		}
	}
	s.mu.RUnlock()

	sort.Strings(victims)
	var firstErr error
	for _, ownerID := range victims {
		revoked, count, rerr := s.revokeSpaceIfExpired(ownerID, cutoff)
		if rerr != nil {
			if !errors.Is(rerr, ErrNotFound) && firstErr == nil {
				firstErr = rerr
			}
			continue
		}
		if revoked {
			removedSpaces++
			removedProfiles += count
		}
	}
	return removedSpaces, removedProfiles, firstErr
}

func (s *Store) scanDisk() error {
	if s.root == nil {
		return nil
	}
	spacesRoot, err := openDirInRoot(s.root, "spaces", false)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer spacesRoot.Close()

	spaceEntries, err := readDirNames(spacesRoot)
	if err != nil {
		return err
	}
	for _, name := range spaceEntries {
		if !ownerIDRe.MatchString(name) {
			continue
		}
		ownerRoot, err := openDirInRoot(spacesRoot, name, false)
		if err != nil {
			return fmt.Errorf("open space dir: %w", err)
		}
		err = s.scanOneSpace(ownerRoot, name)
		ownerRoot.Close()
		if err != nil {
			return err
		}
	}

	tokensRoot, err := openDirInRoot(s.root, "tokens", false)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer tokensRoot.Close()

	tokenEntries, err := readDirNames(tokensRoot)
	if err != nil {
		return err
	}
	for _, fname := range tokenEntries {
		if !strings.HasSuffix(fname, ".json") {
			continue
		}
		data, err := readBoundedFromRoot(tokensRoot, fname, maxTokenFileBytes)
		if err != nil {
			return fmt.Errorf("read token index %s: %w", safeDisplayFileName(fname), err)
		}
		var rec tokenRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			return fmt.Errorf("parse token index %s: %w", safeDisplayFileName(fname), err)
		}
		if fname != rec.SubToken+".json" || !validTokenRecord(rec) {
			continue
		}
		p, ok := s.profiles[rec.OwnerID][rec.ProfileID]
		if !ok || p.SubToken != rec.SubToken {
			continue
		}
		s.tokens[rec.SubToken] = rec
	}
	return nil
}

func (s *Store) scanOneSpace(ownerRoot *os.Root, ownerID string) error {
	spaceData, err := readBoundedFromRoot(ownerRoot, "space.json", maxSpaceFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read space.json: %w", err)
	}
	var sp Space
	if err := json.Unmarshal(spaceData, &sp); err != nil {
		return fmt.Errorf("parse space.json: %w", err)
	}
	if sp.OwnerID != ownerID {
		return fmt.Errorf("space owner mismatch in %s", ownerID)
	}
	if sp.LastActiveAt.IsZero() {
		sp.LastActiveAt = sp.CreatedAt
	}

	entries, err := readDirNames(ownerRoot)
	if err != nil {
		return err
	}
	profiles := make(map[string]Profile)
	for _, fname := range entries {
		if fname == "space.json" || !strings.HasSuffix(fname, ".json") {
			continue
		}
		pid := strings.TrimSuffix(fname, ".json")
		if !profileIDRe.MatchString(pid) {
			continue
		}
		data, err := readBoundedFromRoot(ownerRoot, fname, MaxProfileJSONBytes)
		if err != nil {
			return fmt.Errorf("read profile %s: %w", fname, err)
		}
		var p Profile
		if err := json.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("parse profile %s: %w", fname, err)
		}
		if p.ID != pid || p.OwnerID != ownerID || !subTokenRe.MatchString(p.SubToken) {
			return fmt.Errorf("profile metadata mismatch in %s", fname)
		}
		profiles[pid] = p
		s.tokens[p.SubToken] = tokenRecord{SubToken: p.SubToken, OwnerID: ownerID, ProfileID: pid}
	}
	s.spaces[ownerID] = sp
	s.profiles[ownerID] = profiles
	return nil
}

func validTokenRecord(rec tokenRecord) bool {
	return subTokenRe.MatchString(rec.SubToken) && ownerIDRe.MatchString(rec.OwnerID) && profileIDRe.MatchString(rec.ProfileID)
}

func (s *Store) openOwnerDir(ownerID string, create bool) (spacesRoot, ownerRoot *os.Root, err error) {
	if !ownerIDRe.MatchString(ownerID) {
		return nil, nil, errUnsafePath
	}
	var root *os.Root
	if create {
		root, err = s.ensureRootLocked()
		if err != nil {
			return nil, nil, err
		}
	} else {
		root = s.root
		if root == nil {
			return nil, nil, os.ErrNotExist
		}
	}
	spacesRoot, err = openDirInRoot(root, "spaces", create)
	if err != nil {
		return nil, nil, err
	}
	ownerRoot, err = openDirInRoot(spacesRoot, ownerID, create)
	if err != nil {
		spacesRoot.Close()
		return nil, nil, err
	}
	return spacesRoot, ownerRoot, nil
}

func (s *Store) cacheDirFor(ownerID string, create bool) (*os.Root, *os.Root, error) {
	if !ownerIDRe.MatchString(ownerID) {
		return nil, nil, errUnsafePath
	}
	root, err := s.getRoot(create)
	if err != nil {
		return nil, nil, err
	}
	cacheRoot, err := openDirInRoot(root, "cache", create)
	if err != nil {
		return nil, nil, err
	}
	ownerRoot, err := openDirInRoot(cacheRoot, ownerID, create)
	if err != nil {
		cacheRoot.Close()
		return nil, nil, err
	}
	return cacheRoot, ownerRoot, nil
}

func effectiveMaxProfiles(sp Space, cfg config.Config) int {
	if sp.MaxProfiles > 0 {
		return sp.MaxProfiles
	}
	if cfg.ExpertMaxProfilesPerSpace > 0 {
		return cfg.ExpertMaxProfilesPerSpace
	}
	return config.DefaultExpertMaxProfilesPerSpace
}

func applyInput(p *Profile, in ProfileInput, cfg config.Config) error {
	name := strings.TrimSpace(in.Name)
	if len(name) > maxNameBytes {
		return ErrInvalidInput
	}
	if len(in.URLs) > MaxURLsPerProfile {
		return ErrInvalidInput
	}
	urls := make([]string, 0, len(in.URLs))
	for _, raw := range in.URLs {
		uStr := strings.TrimSpace(raw)
		if uStr == "" || strings.ContainsAny(uStr, "\r\n\t") {
			return ErrInvalidInput
		}
		u, err := url.Parse(uStr)
		if err != nil || u.Host == "" {
			return ErrInvalidInput
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return ErrInvalidInput
		}
		urls = append(urls, uStr)
	}
	staticNodes := in.StaticNodes
	if len(staticNodes) > MaxStaticNodesBytes {
		return ErrInvalidInput
	}
	hasStatic := strings.TrimSpace(staticNodes) != ""
	if hasStatic && !cfg.ExpertAllowStaticNodes {
		return ErrStaticNodesDisabled
	}
	if len(urls) == 0 && !hasStatic {
		return ErrInvalidInput
	}
	if len(in.Options.Include) > MaxFilters || len(in.Options.Exclude) > MaxFilters || len(in.Options.Rename) > MaxRenames {
		return ErrInvalidInput
	}
	for _, pat := range in.Options.Include {
		if len(pat) > maxPatternBytes {
			return ErrInvalidInput
		}
		if _, err := regexp.Compile(pat); err != nil {
			return ErrInvalidInput
		}
	}
	for _, pat := range in.Options.Exclude {
		if len(pat) > maxPatternBytes {
			return ErrInvalidInput
		}
		if _, err := regexp.Compile(pat); err != nil {
			return ErrInvalidInput
		}
	}
	for _, expr := range in.Options.Rename {
		if strings.TrimSpace(expr) == "" || len(expr) > 2*maxPatternBytes {
			return ErrInvalidInput
		}
		rule, err := filter.ParseRenameSpec(expr)
		if err != nil || rule.Pattern == nil || len(rule.Pattern.String()) > maxPatternBytes {
			return ErrInvalidInput
		}
	}
	if len(in.Chains) > MaxChains {
		return ErrInvalidInput
	}
	chains := make([]ChainRuleSpec, len(in.Chains))
	for i, c := range in.Chains {
		cname := strings.TrimSpace(c.Name)
		if len(cname) > maxNameBytes || strings.ContainsAny(cname, "\r\n\t") {
			return ErrInvalidInput
		}
		if strings.TrimSpace(c.Match) == "" || len(c.Match) > maxPatternBytes {
			return ErrInvalidInput
		}
		if _, err := regexp.Compile(c.Match); err != nil {
			return ErrInvalidInput
		}
		dialer := strings.TrimSpace(c.Dialer)
		if dialer == "" || len(dialer) > 512 {
			return ErrInvalidInput
		}
		chains[i] = ChainRuleSpec{Name: cname, Match: c.Match, Dialer: dialer}
	}
	var mods *ProfileModules
	if in.Modules != nil {
		cleaned, merr := CleanModules(in.Modules, in.Target)
		if merr != nil {
			return merr
		}
		mods = cleaned
	}
	var base *ProfileBase
	if strings.TrimSpace(in.Template) == ImportedTemplate {
		// 导入的模板不含节点组与规则，缺少任意一项都无法生成可用配置；sing-box 允许无节点组。
		if in.Base == nil || len(in.Base.Settings) > MaxBaseBytes || mods == nil || (len(mods.Groups) == 0 && in.Base.Target != "singbox") || len(mods.Rules) == 0 {
			return ErrInvalidInput
		}
		b := *in.Base
		base = &b
	}
	if in.Interval < 0 || in.Interval > maxIntervalSec {
		return ErrInvalidInput
	}
	strict := true
	if in.Strict != nil {
		strict = *in.Strict
	}
	filename := strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '/' || r == '\\' || r == '"' || r == '\'' {
			return -1
		}
		return r
	}, strings.TrimSpace(in.Filename))
	if filename == "." || filename == ".." {
		filename = ""
	}
	if len(filename) > 512 || len(in.Template) > 512 {
		return ErrInvalidInput
	}

	p.Name = name
	p.URLs = urls
	if len(p.URLs) == 0 {
		p.URLs = nil
	}
	p.StaticNodes = staticNodes
	p.Target = strings.ToLower(strings.TrimSpace(in.Target))
	p.Ver = in.Ver
	p.Template = strings.TrimSpace(in.Template)
	p.List = in.List
	p.Interval = in.Interval
	p.Filename = filename
	p.Strict = strict
	p.SkipFailed = in.SkipFailed
	p.Options = ProfileOptions{
		Emoji:      cloneBoolPtr(in.Options.Emoji),
		SCV:        cloneBoolPtr(in.Options.SCV),
		UDP:        cloneBoolPtr(in.Options.UDP),
		TFO:        cloneBoolPtr(in.Options.TFO),
		AppendType: in.Options.AppendType,
		Sort:       in.Options.Sort,
		FDN:        cloneBoolPtr(in.Options.FDN),
		Expand:     in.Options.Expand,
		Include:    append([]string(nil), in.Options.Include...),
		Exclude:    append([]string(nil), in.Options.Exclude...),
		Rename:     append([]string(nil), in.Options.Rename...),
	}
	p.Chains = chains
	p.Modules = mods
	p.Base = base
	return nil
}

// invalidModulesError 包装 ErrInvalidInput 但只把具体中文原因暴露给 Error()。
type invalidModulesError struct{ msg string }

func (e *invalidModulesError) Error() string { return e.msg }
func (e *invalidModulesError) Unwrap() error { return ErrInvalidInput }

func invalidModulef(format string, a ...any) error {
	return &invalidModulesError{msg: fmt.Sprintf(format, a...)}
}

func hasBadModuleChars(s string) bool {
	if strings.ContainsAny(s, "\u0085\u2028\u2029") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] == 127 {
			return true
		}
	}
	return false
}

func isINIModulesTarget(target string) bool {
	switch normalizeModulesTarget(target) {
	case "surge", "surfboard", "loon", "quanx":
		return true
	}
	return false
}

func normalizeModulesTarget(target string) string {
	switch t := strings.ToLower(strings.TrimSpace(target)); t {
	case "sing-box", "hiddify":
		return "singbox"
	case "clash", "clashr", "clash-verge", "flclash", "clash-party", "stash":
		return "mihomo"
	case "surge5", "surge6":
		return "surge"
	case "qx", "quantumult-x":
		return "quanx"
	default:
		return t
	}
}

func groupTypesForModulesTarget(target string) []string {
	base := []string{"select", "url-test", "fallback", "load-balance"}
	switch normalizeModulesTarget(target) {
	case "surge":
		return append(base, "smart", "subnet")
	case "surfboard":
		return append(base, "subnet")
	case "loon":
		return append(base, "ssid")
	case "quanx":
		return append(base, "dest-hash", "ssid")
	case "singbox":
		return []string{"select", "url-test"}
	default:
		return base
	}
}

// CleanModules 校验并规范化用户提交的模块配置。返回的错误满足 errors.Is(err, ErrInvalidInput)，
// 且 Error() 为具体中文原因（哪个组/第几条规则、哪个字段、什么原因），不含 Go 内部错误原文。
func CleanModules(in *ProfileModules, target string) (*ProfileModules, error) {
	if in == nil {
		return nil, nil
	}
	tkey := normalizeModulesTarget(target)
	isINI := isINIModulesTarget(tkey)
	rawDNSLines := strings.Split(strings.ReplaceAll(in.DNS, "\r\n", "\n"), "\n")
	for i, ln := range rawDNSLines {
		if hasBadModuleChars(ln) {
			return nil, invalidModulef("DNS 第 %d 行包含控制字符或非法行分隔符", i+1)
		}
	}
	dns := strings.TrimSpace(in.DNS)
	if len(dns) > MaxDNSBytes {
		return nil, invalidModulef("DNS 配置长度超过 %d KB 上限", MaxDNSBytes>>10)
	}
	for i, ln := range strings.Split(dns, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			continue
		}
		if isINI && strings.HasPrefix(strings.TrimSpace(ln), "[") {
			return nil, invalidModulef("DNS 第 %d 行不能以 [ 开头注入区段", i+1)
		}
	}
	if len(in.Groups) > MaxGroups {
		return nil, invalidModulef("节点组数量为 %d，超过上限 %d", len(in.Groups), MaxGroups)
	}
	if len(in.Rules) > MaxRules {
		return nil, invalidModulef("分流规则数量为 %d，超过上限 %d", len(in.Rules), MaxRules)
	}
	allowedTypes := groupTypesForModulesTarget(tkey)
	typeSet := make(map[string]bool, len(allowedTypes))
	for _, t := range allowedTypes {
		typeSet[t] = true
	}
	var groups []ProxyGroupSpec
	regexMembers := 0
	if len(in.Groups) > 0 {
		groups = make([]ProxyGroupSpec, 0, len(in.Groups))
		for gi, g := range in.Groups {
			if hasBadModuleChars(g.Name) {
				return nil, invalidModulef("第 %d 个节点组的 name 名称包含控制字符或换行符", gi+1)
			}
			name := strings.TrimSpace(g.Name)
			if name == "" {
				return nil, invalidModulef("第 %d 个节点组的 name 名称不能为空", gi+1)
			}
			if len(name) > maxNameBytes {
				return nil, invalidModulef("第 %d 个节点组的 name 名称长度超过 %d 字节上限", gi+1, maxNameBytes)
			}
			if strings.ContainsRune(name, ',') || (isINI && strings.ContainsRune(name, '=')) {
				return nil, invalidModulef("第 %d 个节点组的 name 名称包含逗号、等号或控制字符等非法字符", gi+1)
			}
			gtype := strings.ToLower(strings.TrimSpace(g.Type))
			if gtype == "" {
				gtype = "select"
			}
			if !typeSet[gtype] {
				return nil, invalidModulef("节点组「%s」的 type 类型 %s 不支持，可用类型：%s", name, gtype, strings.Join(allowedTypes, ", "))
			}
			isNetGroup := gtype == "subnet" || gtype == "ssid"
			if len(g.Members) > MaxGroupMembers {
				return nil, invalidModulef("节点组「%s」的成员/条件数量超过上限 %d", name, MaxGroupMembers)
			}
			members := make([]string, 0, len(g.Members))
			for mi, m := range g.Members {
				if hasBadModuleChars(m) {
					return nil, invalidModulef("节点组「%s」的第 %d 个成员包含控制字符或换行符", name, mi+1)
				}
				ms := strings.TrimSpace(m)
				if ms == "" {
					continue
				}
				if isNetGroup {
					if len(ms) > maxNameBytes {
						return nil, invalidModulef("节点组「%s」的第 %d 条网络条件过长", name, mi+1)
					}
				} else if emit.IsBackendFilterMember(ms) {
					// 后端以负向匹配等价处理的否定前瞻 FILTER：保留原表达式，按成员长度与筛选数量限额校验。
					if len(ms) > 2*maxPatternBytes || regexMembers >= MaxRegexMembers {
						return nil, invalidModulef("节点组「%s」的筛选成员过长或正则筛选总数超过上限 %d", name, MaxRegexMembers)
					}
					regexMembers++
				} else if pat, ok := emit.IsRegexMember(ms); ok {
					// 正则长度与数量限制必须先于编译检查。
					if len(pat) > maxPatternBytes {
						return nil, invalidModulef("节点组「%s」的正则成员长度超过 %d 字节上限", name, maxPatternBytes)
					}
					if regexMembers++; regexMembers > MaxRegexMembers {
						return nil, invalidModulef("正则筛选成员总数超过上限 %d", MaxRegexMembers)
					}
					if _, err := regexp.Compile(pat); err != nil {
						return nil, invalidModulef("节点组「%s」的第 %d 个正则成员语法无效", name, mi+1)
					}
				} else if len(ms) > maxNameBytes {
					return nil, invalidModulef("节点组「%s」的第 %d 个成员名称过长", name, mi+1)
				}
				members = append(members, ms)
			}
			if len(members) == 0 {
				return nil, invalidModulef("节点组「%s」的 members 成员不能为空", name)
			}
			if hasBadModuleChars(g.URL) {
				return nil, invalidModulef("节点组「%s」的 url 测速地址包含控制字符或换行符", name)
			}
			testURL := strings.TrimSpace(g.URL)
			if len(testURL) > 1024 || strings.ContainsAny(testURL, " \t") || (isINI && strings.ContainsRune(testURL, ',')) {
				return nil, invalidModulef("节点组「%s」的 url 测速地址过长或包含非法字符", name)
			}
			interval := g.Interval
			if interval < 0 || interval > 86400 {
				return nil, invalidModulef("节点组「%s」的 interval 测速间隔须在 0~86400 秒之间（当前 %d）", name, interval)
			}
			tol := g.Tolerance
			if tol < 0 || tol > 60000 {
				return nil, invalidModulef("节点组「%s」的 tolerance 容差须在 0~60000 毫秒之间（当前 %d）", name, tol)
			}
			extra, err := emit.CleanGroupExtra(tkey, g.Extra)
			if err != nil {
				return nil, invalidModulef("节点组「%s」的 Extra 附加参数无效：%s", name, err.Error())
			}
			groups = append(groups, ProxyGroupSpec{
				Name:      name,
				Type:      gtype,
				Members:   members,
				URL:       testURL,
				Interval:  interval,
				Tolerance: tol,
				Extra:     extra,
			})
		}
	}
	var rules []RoutingRuleSpec
	if len(in.Rules) > 0 {
		rules = make([]RoutingRuleSpec, 0, len(in.Rules))
		for ri, r := range in.Rules {
			rn := ri + 1
			if hasBadModuleChars(r.Type) || hasBadModuleChars(r.Value) || hasBadModuleChars(r.Policy) || hasBadModuleChars(r.Options) {
				return nil, invalidModulef("第 %d 条规则的 Type/Value/Policy/Options 字段包含控制字符或换行符", rn)
			}
			rt := strings.ToUpper(strings.TrimSpace(r.Type))
			val := strings.TrimSpace(r.Value)
			pol := strings.TrimSpace(r.Policy)
			if rt == "" {
				return nil, invalidModulef("第 %d 条规则的 Type 类型不能为空", rn)
			}
			if len(rt) > 64 || strings.ContainsRune(rt, ',') {
				return nil, invalidModulef("第 %d 条规则的 Type 类型包含非法字符或过长", rn)
			}
			if rt == "JSON" {
				compact, err := emit.CleanSingBoxRule(val)
				if err != nil {
					return nil, invalidModulef("第 %d 条规则的 JSON Value 无效：%s", rn, err.Error())
				}
				val = compact
			} else if len(val) > 2048 {
				return nil, invalidModulef("第 %d 条规则（%s）的 Value 内容过长或包含控制字符", rn, rt)
			}
			switch rt {
			case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "GEOIP", "RULE-SET":
				if strings.ContainsRune(val, ',') {
					return nil, invalidModulef("第 %d 条规则（%s）的 Value 不能包含逗号", rn, rt)
				}
			}
			if pol == "" {
				return nil, invalidModulef("第 %d 条规则（%s）的 Policy 策略不能为空", rn, rt)
			}
			if len(pol) > maxNameBytes || strings.ContainsRune(pol, ',') || hasBadModuleChars(pol) {
				return nil, invalidModulef("第 %d 条规则（%s）的 Policy 策略名过长或包含非法字符", rn, rt)
			}
			if rt != "MATCH" && rt != "FINAL" && val == "" {
				return nil, invalidModulef("第 %d 条规则（%s）的 Value 内容不能为空", rn, rt)
			}
			options := strings.TrimSpace(r.Options)
			if len(options) > 512 {
				return nil, invalidModulef("第 %d 条规则（%s）的 Options 附加选项过长或包含非法换行、控制字符", rn, rt)
			}
			behavior, format := "", ""
			if rt == "RULE-SET" && strings.Contains(val, "://") {
				u, err := url.Parse(val)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || strings.ContainsAny(val, " \t") {
					return nil, invalidModulef("第 %d 条远程规则的 Value 不是有效的 http(s) 规则链接", rn)
				}
				behavior = strings.ToLower(strings.TrimSpace(r.Behavior))
				format = strings.ToLower(strings.TrimSpace(r.Format))
				switch behavior {
				case "", "classical", "domain", "ipcidr":
				default:
					return nil, invalidModulef("第 %d 条远程规则的 Behavior 内容类型 %s 不支持", rn, behavior)
				}
				switch format {
				case "", "yaml", "text", "mrs", "binary", "source":
				default:
					return nil, invalidModulef("第 %d 条远程规则的 Format 格式 %s 不支持", rn, format)
				}
			}
			rules = append(rules, RoutingRuleSpec{
				Type:      rt,
				Value:     val,
				Policy:    pol,
				NoResolve: r.NoResolve,
				Behavior:  behavior,
				Format:    format,
				Options:   options,
			})
		}
	}
	if dns == "" && len(groups) == 0 && len(rules) == 0 {
		return nil, nil
	}
	return &ProfileModules{DNS: dns, Groups: groups, Rules: rules}, nil
}

func cloneModules(m *ProfileModules) *ProfileModules {
	if m == nil {
		return nil
	}
	out := &ProfileModules{DNS: m.DNS}
	if len(m.Groups) > 0 {
		out.Groups = make([]ProxyGroupSpec, len(m.Groups))
		for i, g := range m.Groups {
			out.Groups[i] = g
			out.Groups[i].Members = append([]string(nil), g.Members...)
		}
	}
	if len(m.Rules) > 0 {
		out.Rules = append([]RoutingRuleSpec(nil), m.Rules...)
	}
	return out
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	b := *v
	return &b
}

func cloneProfile(p Profile) Profile {
	out := p
	out.URLs = append([]string(nil), p.URLs...)
	out.Chains = append([]ChainRuleSpec(nil), p.Chains...)
	out.Modules = cloneModules(p.Modules)
	out.Options = p.Options
	out.Options.Emoji = cloneBoolPtr(p.Options.Emoji)
	out.Options.SCV = cloneBoolPtr(p.Options.SCV)
	out.Options.UDP = cloneBoolPtr(p.Options.UDP)
	out.Options.TFO = cloneBoolPtr(p.Options.TFO)
	out.Options.FDN = cloneBoolPtr(p.Options.FDN)
	out.Options.Include = append([]string(nil), p.Options.Include...)
	out.Options.Exclude = append([]string(nil), p.Options.Exclude...)
	out.Options.Rename = append([]string(nil), p.Options.Rename...)
	return out
}

func marshalBounded(v any, maxBytes int) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	data := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(data) > maxBytes {
		return nil, ErrInvalidInput
	}
	return data, nil
}

func writeSpaceFile(ownerRoot *os.Root, sp Space) error {
	data, err := marshalBounded(sp, maxSpaceFileBytes)
	if err != nil {
		return err
	}
	return writeFileAtomicInRoot(ownerRoot, "space.json", data)
}

func persistProfileInDir(root *os.Root, p Profile) error {
	spacesRoot, err := openDirInRoot(root, "spaces", false)
	if err != nil {
		return err
	}
	defer spacesRoot.Close()
	ownerRoot, err := openDirInRoot(spacesRoot, p.OwnerID, false)
	if err != nil {
		return err
	}
	defer ownerRoot.Close()
	data, err := marshalBounded(p, MaxProfileJSONBytes)
	if err != nil {
		return err
	}
	return writeFileAtomicInRoot(ownerRoot, p.ID+".json", data)
}

func openStoreRoot(dir string, create bool) (*os.Root, error) {
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve profile root: %w", err)
	}
	parentPath := filepath.Dir(absRoot)
	base := filepath.Base(absRoot)
	if parentPath == absRoot || base == "" || base == "." || base == string(filepath.Separator) {
		root, err := os.OpenRoot(absRoot)
		if err != nil {
			if !create && os.IsNotExist(err) {
				return nil, nil
			}
			return nil, err
		}
		_ = root.Chmod(".", 0o700)
		return root, nil
	}
	if create {
		if err := os.MkdirAll(parentPath, 0o700); err != nil {
			return nil, fmt.Errorf("create profile parent dir: %w", err)
		}
	}
	parentRoot, err := os.OpenRoot(parentPath)
	if err != nil {
		if !create && os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer parentRoot.Close()

	info, err := parentRoot.Lstat(base)
	if os.IsNotExist(err) {
		if !create {
			return nil, nil
		}
		if mkErr := parentRoot.Mkdir(base, 0o700); mkErr != nil && !os.IsExist(mkErr) {
			return nil, mkErr
		}
		info, err = parentRoot.Lstat(base)
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("profile root %s must be a regular directory", absRoot)
	}
	root, err := parentRoot.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	_ = root.Chmod(".", 0o700)
	return root, nil
}

func openDirInRoot(parent *os.Root, name string, create bool) (*os.Root, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return nil, errUnsafePath
	}
	info, err := parent.Lstat(name)
	if os.IsNotExist(err) && create {
		if mkErr := parent.Mkdir(name, 0o700); mkErr != nil && !os.IsExist(mkErr) {
			return nil, mkErr
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: %s must be a directory", errUnsafePath, name)
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	_ = sub.Chmod(".", 0o700)
	return sub, nil
}

func sanitizeFnameErr(err error, fname string) error {
	if err == nil {
		return nil
	}
	disp := safeDisplayFileName(fname)
	if disp == fname {
		return err
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return &os.LinkError{Op: le.Op, Old: strings.ReplaceAll(le.Old, fname, disp), New: strings.ReplaceAll(le.New, fname, disp), Err: le.Err}
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return &os.PathError{Op: pe.Op, Path: strings.ReplaceAll(pe.Path, fname, disp), Err: pe.Err}
	}
	if strings.Contains(err.Error(), fname) {
		return errors.New(strings.ReplaceAll(err.Error(), fname, disp))
	}
	return err
}

func safeDisplayFileName(fname string) string {
	base := strings.TrimSuffix(fname, ".json")
	if strings.HasSuffix(fname, ".json") && subTokenRe.MatchString(base) {
		sum := sha256.Sum256([]byte(fname))
		return "token-" + hex.EncodeToString(sum[:4]) + ".json"
	}
	return fname
}

func readBoundedFromRoot(sub *os.Root, fname string, maxBytes int64) ([]byte, error) {
	linfo, err := sub.Lstat(fname)
	if err != nil {
		return nil, sanitizeFnameErr(err, fname)
	}
	display := safeDisplayFileName(fname)
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s must be a regular file", errUnsafePath, display)
	}
	if linfo.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes limit", display, maxBytes)
	}
	f, err := sub.Open(fname)
	if err != nil {
		return nil, sanitizeFnameErr(err, fname)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, sanitizeFnameErr(err, fname)
	}
	if !finfo.Mode().IsRegular() {
		return nil, errUnsafePath
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, sanitizeFnameErr(err, fname)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes limit", display, maxBytes)
	}
	return data, nil
}

func writeFileAtomicInRoot(sub *os.Root, fname string, data []byte) error {
	if fname == "" || strings.ContainsAny(fname, `/\`) {
		return errUnsafePath
	}
	if linfo, err := sub.Lstat(fname); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return fmt.Errorf("%w: target %s is not a regular file", errUnsafePath, safeDisplayFileName(fname))
		}
	} else if !os.IsNotExist(err) {
		return sanitizeFnameErr(err, fname)
	}

	var rb [8]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return err
	}
	tmpName := ".profile-" + hex.EncodeToString(rb[:]) + ".tmp"
	f, err := sub.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	_ = f.Chmod(0o600)
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = sub.Rename(tmpName, fname)
	}
	if werr != nil {
		_ = sub.Remove(tmpName)
		return fmt.Errorf("atomic write %s: %w", safeDisplayFileName(fname), sanitizeFnameErr(werr, fname))
	}
	return nil
}

func removeTreeInRoot(parent *os.Root, name string) error {
	info, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return parent.Remove(name)
	}
	return parent.RemoveAll(name)
}

func readDirNames(sub *os.Root) ([]string, error) {
	f, err := sub.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}
