package metrics

import (
	"maps"
	"runtime"
	"sync"
	"time"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

// Snapshot is a JSON-safe runtime metrics view for the Admin dashboard.
type Snapshot struct {
	StartedAt       time.Time        `json:"started_at"`
	UptimeSeconds   int64            `json:"uptime_seconds"`
	GoVersion       string           `json:"go_version"`
	TotalRequests   int64            `json:"total_requests"`
	PostRequests    int64            `json:"post_requests"`
	GetRequests     int64            `json:"get_requests"`
	HeadRequests    int64            `json:"head_requests"`
	Status2xx       int64            `json:"status_2xx"`
	Status4xx       int64            `json:"status_4xx"`
	Status5xx       int64            `json:"status_5xx"`
	TargetMihomo    int64            `json:"target_mihomo"`
	TargetMixed     int64            `json:"target_mixed"`
	TargetSurge5    int64            `json:"target_surge5"`
	TargetSurge6    int64            `json:"target_surge6"`
	ExportedNodes   int64            `json:"exported_nodes"`
	SkippedNodes    int64            `json:"skipped_nodes"`
	DegradedParams  int64            `json:"degraded_params"`
	SkippedReasons  map[string]int64 `json:"skipped_reasons"`
	DegradedReasons map[string]int64 `json:"degraded_reasons"`
}

// Store keeps pure in-memory runtime counters.
type Store struct {
	mu              sync.RWMutex
	startedAt       time.Time
	totalRequests   int64
	postRequests    int64
	getRequests     int64
	headRequests    int64
	status2xx       int64
	status4xx       int64
	status5xx       int64
	targetMihomo    int64
	targetMixed     int64
	targetSurge5    int64
	targetSurge6    int64
	exportedNodes   int64
	skippedNodes    int64
	degradedParams  int64
	skippedReasons  map[string]int64
	degradedReasons map[string]int64
}

// New creates an initialized metrics Store.
func New() *Store {
	return &Store{
		startedAt:       time.Now().UTC(),
		skippedReasons:  make(map[string]int64),
		degradedReasons: make(map[string]int64),
	}
}

// RecordConversion records one /api/convert request outcome.
func (s *Store) RecordConversion(method string, target model.Target, ver model.SurgeVer, status int, rep report.Report) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.totalRequests++
	switch method {
	case "POST":
		s.postRequests++
	case "GET":
		s.getRequests++
	case "HEAD":
		s.headRequests++
	}

	switch {
	case status >= 200 && status < 300:
		s.status2xx++
	case status >= 400 && status < 500:
		s.status4xx++
	case status >= 500:
		s.status5xx++
	}

	if status >= 200 && status < 300 {
		switch target {
		case model.TargetMihomo:
			s.targetMihomo++
		case model.TargetMixed:
			s.targetMixed++
		case model.TargetSurge:
			if ver == model.SurgeVer5 {
				s.targetSurge5++
			} else {
				s.targetSurge6++
			}
		}
		s.exportedNodes += int64(rep.ExportedNodes)
		s.skippedNodes += int64(rep.SkippedNodes)
		s.degradedParams += int64(rep.DegradedParams)
		for k, v := range rep.SkippedByReason {
			s.skippedReasons[k] += int64(v)
		}
		for k, v := range rep.DegradedByReason {
			s.degradedReasons[k] += int64(v)
		}
	}
}

// Snapshot returns an immutable copy of current metrics.
func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return Snapshot{
		StartedAt:       s.startedAt,
		UptimeSeconds:   int64(time.Since(s.startedAt).Seconds()),
		GoVersion:       runtime.Version(),
		TotalRequests:   s.totalRequests,
		PostRequests:    s.postRequests,
		GetRequests:     s.getRequests,
		HeadRequests:    s.headRequests,
		Status2xx:       s.status2xx,
		Status4xx:       s.status4xx,
		Status5xx:       s.status5xx,
		TargetMihomo:    s.targetMihomo,
		TargetMixed:     s.targetMixed,
		TargetSurge5:    s.targetSurge5,
		TargetSurge6:    s.targetSurge6,
		ExportedNodes:   s.exportedNodes,
		SkippedNodes:    s.skippedNodes,
		DegradedParams:  s.degradedParams,
		SkippedReasons:  maps.Clone(s.skippedReasons),
		DegradedReasons: maps.Clone(s.degradedReasons),
	}
}
