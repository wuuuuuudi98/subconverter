package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"subconverter/internal/clientip"
)

const (
	// 单次转换是 CPU/内存密集型操作；64 路并发已覆盖常规订阅吞吐，超出后限制内存与协程膨胀。
	convertMaxConcurrent = 64
	// 单客户端并发子上限：正常客户端多标签/并行刷新远低于 16；16×多用户仍可打满全局 64 槽，
	// 但单个客户端最多只占 16 个，无法靠慢 body 或慢上游独占全局并发名额。
	convertPerClientMaxConcurrent = 16
	// 单客户端并发排队（等待子名额）上限：防止单客户端堆积无限等待协程和 timer。
	// 16 个在途 + 16 个排队足以覆盖正常重试，超出立即 503 + Retry-After 快速失败。
	convertPerClientMaxWaiters = 16
	// 饱和时短暂排队等待时间，超时返回 503 让客户端退避重试。
	convertQueueWait = 2 * time.Second
	// 合并/解析后的节点数上限：大型机场订阅通常在 2 万节点以内，5 万留出约 2.5 倍余量。
	maxConvertNodes = 50000
	// 输出字节上限：2 万节点 YAML 约 4–10 MiB，叠加规则展开一般 < 32 MiB，64 MiB 留有充足余量。
	maxConvertOutputBytes = 64 << 20
)

type convertConcurrencyGate struct {
	sem          chan struct{}
	perClientMax int
	maxWaiters   int
	wait         time.Duration
	clientKey    func(*http.Request) string

	mu      sync.Mutex
	clients map[string]int
	waiting map[string]int
	changed chan struct{}
}

func newConvertConcurrencyGate(max int) *convertConcurrencyGate {
	if max <= 0 {
		max = 1
	}
	return &convertConcurrencyGate{
		sem:          make(chan struct{}, max),
		perClientMax: convertPerClientMaxConcurrent,
		maxWaiters:   convertPerClientMaxWaiters,
		wait:         convertQueueWait,
		clients:      make(map[string]int),
		waiting:      make(map[string]int),
		changed:      make(chan struct{}),
	}
}

func (g *convertConcurrencyGate) keyFor(r *http.Request) string {
	if g.clientKey != nil {
		return g.clientKey(r)
	}
	return clientip.PeerIP(r.RemoteAddr)
}

// acquireClient 先拿单客户端名额（等待期间不占全局槽）。释放函数保证只生效一次且归零即删 map 键。
func (g *convertConcurrencyGate) acquireClient(ctx context.Context, key string, deadline time.Time) (func(), bool) {
	max := g.perClientMax
	if max <= 0 {
		max = convertPerClientMaxConcurrent
	}
	for {
		g.mu.Lock()
		if cur := g.clients[key]; cur < max {
			g.clients[key] = cur + 1
			g.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() { g.releaseClient(key) })
			}, true
		}
		maxW := g.maxWaiters
		if maxW <= 0 {
			maxW = convertPerClientMaxWaiters
		}
		if g.waiting[key] >= maxW {
			g.mu.Unlock()
			return nil, false
		}
		g.waiting[key]++
		ch := g.changed
		g.mu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			g.decWaiting(key)
			return nil, false
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ctx.Done():
			timer.Stop()
			g.decWaiting(key)
			return nil, false
		case <-timer.C:
			g.decWaiting(key)
			return nil, false
		case <-ch:
			timer.Stop()
			g.decWaiting(key)
		}
	}
}

func (g *convertConcurrencyGate) decWaiting(key string) {
	g.mu.Lock()
	if n := g.waiting[key] - 1; n <= 0 {
		delete(g.waiting, key)
	} else {
		g.waiting[key] = n
	}
	g.mu.Unlock()
}

func (g *convertConcurrencyGate) releaseClient(key string) {
	g.mu.Lock()
	if n := g.clients[key] - 1; n <= 0 {
		delete(g.clients, key)
	} else {
		g.clients[key] = n
	}
	close(g.changed)
	g.changed = make(chan struct{})
	g.mu.Unlock()
}

func (g *convertConcurrencyGate) wrapFunc(next func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if ctx.Err() != nil {
			writeGateBusy(w, r)
			return
		}
		wait := g.wait
		if wait <= 0 {
			wait = convertQueueWait
		}
		deadline := time.Now().Add(wait)

		// 先取按客户端子上限：等待子上限期间绝不占用全局名额。
		releaseClient, ok := g.acquireClient(ctx, g.keyFor(r), deadline)
		if !ok {
			writeGateBusy(w, r)
			return
		}
		defer releaseClient()
		// select 在 ctx 已取消且名额同时就绪时可能随机选中名额分支，须重查 ctx。
		if ctx.Err() != nil {
			writeGateBusy(w, r)
			return
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			writeGateBusy(w, r)
			return
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case g.sem <- struct{}{}:
			defer func() { <-g.sem }()
			if ctx.Err() != nil {
				writeGateBusy(w, r)
				return
			}
			next(w, r)
		case <-ctx.Done():
			w.WriteHeader(http.StatusServiceUnavailable)
		case <-timer.C:
			writeGateBusy(w, r)
		}
	}
}

func writeGateBusy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Retry-After", "2")
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "conversion service busy, retry later"})
	}
}
