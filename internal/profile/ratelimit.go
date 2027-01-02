package profile

import (
	"strings"
	"sync"
	"time"

	"subconverter/internal/config"
)

const maxRateWindows = 16384

type rateBucketSpec struct {
	limit  int
	window time.Duration
}

var rateBucketSpecs = map[string]rateBucketSpec{
	"create_space":  {limit: 3, window: 10 * time.Minute},
	"write_profile": {limit: 20, window: time.Minute},
	"preview":       {limit: 20, window: time.Minute},
	"import":        {limit: 10, window: time.Minute},
	"auth_fail":     {limit: 10, window: 10 * time.Minute},
}

type rateWindow struct {
	count   int
	resetAt time.Time
}

type RateLimiter struct {
	cfgFn func() config.Config

	mu        sync.Mutex
	windows   map[string]rateWindow
	lastSweep time.Time
}

func NewRateLimiter(cfgFn func() config.Config) *RateLimiter {
	if cfgFn == nil {
		cfgFn = func() config.Config { return config.Config{} }
	}
	return &RateLimiter{
		cfgFn:   cfgFn,
		windows: make(map[string]rateWindow),
	}
}

func (rl *RateLimiter) Allow(ip, bucket string) bool {
	cfg := rl.cfgFn()
	if !cfg.ExpertIPRateLimit {
		return true
	}
	bucket = strings.TrimSpace(bucket)
	spec, ok := rateBucketSpecs[bucket]
	if !ok || spec.limit <= 0 {
		return true
	}

	now := time.Now()
	key := bucket + "\x00" + ip

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if now.Sub(rl.lastSweep) >= time.Minute {
		for k, w := range rl.windows {
			if !now.Before(w.resetAt) {
				delete(rl.windows, k)
			}
		}
		rl.lastSweep = now
	}
	if len(rl.windows) >= maxRateWindows {
		removed := 0
		for k := range rl.windows {
			delete(rl.windows, k)
			removed++
			if removed >= 64 {
				break
			}
		}
	}

	w, exists := rl.windows[key]
	if !exists || !now.Before(w.resetAt) {
		rl.windows[key] = rateWindow{count: 1, resetAt: now.Add(spec.window)}
		return true
	}
	if w.count >= spec.limit {
		return false
	}
	w.count++
	rl.windows[key] = w
	return true
}
