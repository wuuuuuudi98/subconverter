package metrics

import (
	"maps"
	"runtime"
	"sync"
	"time"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

type Snapshot struct {
	StartedAt          time.Time        `json:"started_at"`
	UptimeSeconds      int64            `json:"uptime_seconds"`
	GoVersion          string           `json:"go_version"`
	TotalRequests      int64            `json:"total_requests"`
	PostRequests       int64            `json:"post_requests"`
	GetRequests        int64            `json:"get_requests"`
	HeadRequests       int64            `json:"head_requests"`
	Status2xx          int64            `json:"status_2xx"`
	Status4xx          int64            `json:"status_4xx"`
	Status5xx          int64            `json:"status_5xx"`
	TargetMihomo       int64            `json:"target_mihomo"`
	TargetMixed        int64            `json:"target_mixed"`
	TargetSurge5       int64            `json:"target_surge5"`
	TargetSurge6       int64            `json:"target_surge6"`
	TargetLoon         int64            `json:"target_loon"`
	TargetQuanX        int64            `json:"target_quanx"`
	TargetShadowrocket int64            `json:"target_shadowrocket"`
	TargetSingBox      int64            `json:"target_singbox"`
	TargetSurfboard    int64            `json:"target_surfboard"`
	ExportedNodes      int64            `json:"exported_nodes"`
	SkippedNodes       int64            `json:"skipped_nodes"`
	DegradedParams     int64            `json:"degraded_params"`
	SkippedReasons     map[string]int64 `json:"skipped_reasons"`
	DegradedReasons    map[string]int64 `json:"degraded_reasons"`
}

type Store struct {
	mu      sync.RWMutex
	started time.Time
	c       map[string]int64
	sr, dr  map[string]int64
}

func New() *Store {
	return &Store{started: time.Now().UTC(), c: map[string]int64{}, sr: map[string]int64{}, dr: map[string]int64{}}
}
func (s *Store) RecordConversion(method string, target model.Target, ver model.SurgeVer, status int, rep report.Report) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c["total"]++
	s.c["m:"+methodBucket(method)]++
	switch {
	case status >= 200 && status < 300:
		s.c["2"]++
	case status >= 400 && status < 500:
		s.c["4"]++
	case status >= 500:
		s.c["5"]++
	}
	if status >= 200 && status < 300 {
		tk := string(target)
		if target == model.TargetSurge {
			tk = "surge5"
			if ver != model.SurgeVer5 {
				tk = "surge6"
			}
		}
		s.c["t:"+tk]++
		s.c["exported"] += int64(rep.ExportedNodes)
		s.c["skipped"] += int64(rep.SkippedNodes)
		s.c["degraded"] += int64(rep.DegradedParams)
		for k, v := range rep.SkippedByReason {
			s.sr[k] += int64(v)
		}
		for k, v := range rep.DegradedByReason {
			s.dr[k] += int64(v)
		}
	}
}
func methodBucket(method string) string {
	switch method {
	case "GET", "HEAD", "POST":
		return method
	default:
		return "other"
	}
}

func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.c
	return Snapshot{StartedAt: s.started, UptimeSeconds: int64(time.Since(s.started).Seconds()), GoVersion: runtime.Version(), TotalRequests: c["total"], PostRequests: c["m:POST"], GetRequests: c["m:GET"], HeadRequests: c["m:HEAD"], Status2xx: c["2"], Status4xx: c["4"], Status5xx: c["5"], TargetMihomo: c["t:mihomo"], TargetMixed: c["t:mixed"], TargetSurge5: c["t:surge5"], TargetSurge6: c["t:surge6"], TargetLoon: c["t:loon"], TargetQuanX: c["t:quanx"], TargetShadowrocket: c["t:shadowrocket"], TargetSingBox: c["t:singbox"], TargetSurfboard: c["t:surfboard"], ExportedNodes: c["exported"], SkippedNodes: c["skipped"], DegradedParams: c["degraded"], SkippedReasons: maps.Clone(s.sr), DegradedReasons: maps.Clone(s.dr)}
}
