package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"subconverter/internal/metrics"
	"subconverter/internal/profile"
)

func TestPreviewAndShortSubPreFilterNodeLimit(t *testing.T) {
	ssB64 := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw"))
	var allBody, filteredBody strings.Builder
	for i := 0; i < maxConvertNodes+1; i++ {
		fmt.Fprintf(&allBody, "ss://%s@1.2.3.4:8388#node-%d\n", ssB64, i)
		name := fmt.Sprintf("keep-%d", i)
		if i < 2 {
			name = fmt.Sprintf("dropme-%d", i)
		}
		fmt.Fprintf(&filteredBody, "ss://%s@1.2.3.4:8388#%s\n", ssB64, name)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/filtered" {
			_, _ = io.WriteString(w, filteredBody.String())
			return
		}
		_, _ = io.WriteString(w, allBody.String())
	}))
	defer upstream.Close()

	cfgMgr := loadLimitsTestConfig(t, "SUBCONVERTER_ALLOW_PRIVATE_FETCH=true\nSUBCONVERTER_ALLOW_GET_FETCH=true")
	store, err := profile.NewStore(t.TempDir(), cfgMgr.Snapshot)
	if err != nil {
		t.Fatalf("profile.NewStore: %v", err)
	}
	defer store.Close()
	sp, spaceKey, err := store.CreateSpace("limit-space", true, 0)
	if err != nil {
		t.Fatalf("CreateSpace: %v", err)
	}

	eh := newExpertHandler(cfgMgr, nil, metrics.New(), store)

	t.Run("preview 50001 raw surviving filter returns 413", func(t *testing.T) {
		body, _ := json.Marshal(previewRequest{ProfileInput: profile.ProfileInput{
			Name: "p1", Target: "mihomo", URLs: []string{upstream.URL + "/all"}, Options: profile.ProfileOptions{},
		}, Refresh: true})
		req := httptest.NewRequest(http.MethodPost, "/api/expert/preview", strings.NewReader(string(body)))
		req.Header.Set("X-Space-Key", spaceKey)
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.101:1001"
		rec := httptest.NewRecorder()
		eh.handlePreview(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 for 50001 nodes in preview, got %d body=%s", rec.Code, rec.Body.String()[:min(200, rec.Body.Len())])
		}
	})

	t.Run("preview 50001 raw filtered to below limit still 413 before filter", func(t *testing.T) {
		body, _ := json.Marshal(previewRequest{ProfileInput: profile.ProfileInput{
			Name: "p2", Target: "mihomo", URLs: []string{upstream.URL + "/filtered"},
			Options: profile.ProfileOptions{Exclude: []string{"^dropme"}},
		}, Refresh: true})
		req := httptest.NewRequest(http.MethodPost, "/api/expert/preview", strings.NewReader(string(body)))
		req.Header.Set("X-Space-Key", spaceKey)
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.102:1002"
		rec := httptest.NewRecorder()
		eh.handlePreview(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 before filter for 50001 raw nodes, got %d", rec.Code)
		}
	})

	t.Run("short sub /p/ checks allNodes before filter", func(t *testing.T) {
		prof, err := store.CreateProfile(sp.OwnerID, profile.ProfileInput{
			Name: "short-limit", Target: "mihomo", URLs: []string{upstream.URL + "/filtered"},
			Options: profile.ProfileOptions{Exclude: []string{"^dropme"}},
		})
		if err != nil {
			t.Fatalf("CreateProfile: %v", err)
		}
		router := NewRouterWithProfileStore(cfgMgr, nil, metrics.New(), store)
		req := httptest.NewRequest(http.MethodGet, "/p/"+prof.SubToken, nil)
		req.RemoteAddr = "198.51.100.103:1003"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected /p/ to return 413 for 50001 raw nodes before filter, got %d", rec.Code)
		}
	})
}

func TestPreviewNon413RenderErrorKeepsExistingBehavior(t *testing.T) {
	// 一个正常节点 + 两个 dialer-proxy 相互成环的节点（导出跳过），fdn=false 触发 renderExport 400。
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxies:\n  - {name: ok, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}\n  - {name: cycA, type: ss, server: 1.2.3.5, port: 8388, cipher: aes-128-gcm, password: pw, dialer-proxy: cycB}\n  - {name: cycB, type: ss, server: 1.2.3.6, port: 8388, cipher: aes-128-gcm, password: pw, dialer-proxy: cycA}\n")
	}))
	defer upstream.Close()

	cfgMgr := loadLimitsTestConfig(t, "SUBCONVERTER_ALLOW_PRIVATE_FETCH=true\nSUBCONVERTER_ALLOW_GET_FETCH=true")
	store, err := profile.NewStore(t.TempDir(), cfgMgr.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, spaceKey, err := store.CreateSpace("fdn-space", true, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := false
	eh := newExpertHandler(cfgMgr, nil, metrics.New(), store)
	body, _ := json.Marshal(previewRequest{ProfileInput: profile.ProfileInput{
		Name: "fdn", Target: "mihomo", URLs: []string{upstream.URL}, Options: profile.ProfileOptions{FDN: &f},
	}, Refresh: true})
	req := httptest.NewRequest(http.MethodPost, "/api/expert/preview", strings.NewReader(string(body)))
	req.Header.Set("X-Space-Key", spaceKey)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.110:1001"
	rec := httptest.NewRecorder()
	eh.handlePreview(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("non-413 render error (fdn=false 400) must keep HTTP 200 preview response, got %d body=%s", rec.Code, rec.Body.String()[:min(200, rec.Body.Len())])
	}
	var out struct {
		ConfigPreview string `json:"config_preview"`
		SkippedNodes  int    `json:"skipped_nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.ConfigPreview != "" {
		t.Fatalf("expected empty config_preview on render 400, got %q", out.ConfigPreview)
	}
	if out.SkippedNodes == 0 {
		t.Fatalf("expected skipped node from broken chain (test setup sanity), got %+v", out)
	}
}

type spyConnListener struct {
	net.Listener
	mu       sync.Mutex
	conns    []*deadlineSpyConn
	nextSlow bool
}

type deadlineSpyConn struct {
	net.Conn
	mu             sync.Mutex
	deadline       time.Time
	calls          []time.Time
	writeDeadlines []time.Time
	firstWriteAt   time.Time
	firstWriteCh   chan struct{}
	closed         chan struct{}
	slowSink       bool
}

func (c *deadlineSpyConn) Close() error {
	c.mu.Lock()
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *deadlineSpyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *deadlineSpyConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.calls = append(c.calls, t)
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

// 模拟慢接收端：服务端 socket 写阻塞直到当前 write deadline 到期；若从未设 deadline 则一直阻塞。
func (c *deadlineSpyConn) writeDeadlinesSnapshot() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.writeDeadlines...)
}

func (c *deadlineSpyConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.firstWriteAt.IsZero() {
		c.firstWriteAt = time.Now()
	}
	slow := c.slowSink
	c.writeDeadlines = append(c.writeDeadlines, c.deadline)
	c.mu.Unlock()
	select {
	case c.firstWriteCh <- struct{}{}:
	default:
	}
	if !slow {
		return c.Conn.Write(p)
	}
	for {
		c.mu.Lock()
		dl := c.deadline
		c.mu.Unlock()
		if !dl.IsZero() && time.Now().After(dl) {
			return 0, &net.OpError{Op: "write", Net: "tcp", Err: errWriteTimeout{}}
		}
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		case <-time.After(5 * time.Millisecond):
		}
	}
}

type errWriteTimeout struct{}

func (errWriteTimeout) Error() string   { return "i/o timeout" }
func (errWriteTimeout) Timeout() bool   { return true }
func (errWriteTimeout) Temporary() bool { return true }

func (l *spyConnListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	sc := &deadlineSpyConn{Conn: c, closed: make(chan struct{}), firstWriteCh: make(chan struct{}, 1), slowSink: l.nextSlow}
	l.nextSlow = false
	l.conns = append(l.conns, sc)
	l.mu.Unlock()
	return sc, nil
}

// 真实 TCP 服务端 + 可注入短写超时：tightenWriteDeadline 在转换结果写出前设置收紧的写截止时间（不 Flush、不清零），
// 依赖非零的 http.Server.WriteTimeout（300s）在下一请求读取后重置连接写截止时间，因此 keep-alive 不残留；
// 慢接收子测试确保 handler 在响应 body 写 socket 时即阻塞，验证写超时到期后释放 gate 名额。
// 说明：Windows loopback 内核缓冲会吞掉整个大响应，单靠在客户端不读无法稳定产生反压，故用 socket 包装模拟慢接收写阻塞，
// 而 deadline 设置与超时错误均来自真实 net/http Server 与 ResponseController -> statusWriter(Unwrap) -> socket 链路。
func TestWriteDeadlineSlowReaderAndNoResidualDeadline(t *testing.T) {
	ssB64 := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw"))

	cfgMgr := loadLimitsTestConfig(t, "SUBCONVERTER_MAX_BODY_MB=100")
	gate := newConvertConcurrencyGate(convertMaxConcurrent)
	router := newRouterWithGate(cfgMgr, nil, metrics.New(), nil, gate)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &spyConnListener{Listener: rawLn}
	// 与生产一致的非零 WriteTimeout：tightenWriteDeadline 依赖它在每次新请求读取后重置连接写截止时间。
	srv := &http.Server{Handler: router, WriteTimeout: 300 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	t.Run("slow sink write deadline frees slot", func(t *testing.T) {
		const injectedTimeout = 500 * time.Millisecond
		testWriteTimeoutNanos.Store(int64(injectedTimeout))
		defer testWriteTimeoutNanos.Store(0)

		ln.mu.Lock()
		ln.nextSlow = true
		before := len(ln.conns)
		ln.mu.Unlock()

		var bodyBuilder strings.Builder
		for i := 0; i < 5000; i++ {
			fmt.Fprintf(&bodyBuilder, "ss://%s@1.2.3.4:8388#node-%d\n", ssB64, i)
		}
		largeBody := bodyBuilder.String() // 约数百 KB YAML，远超 4KB 缓冲，确保 handler 内即阻塞在 socket 写

		ctx, cancel := context.WithCancel(context.Background())
		tr := &http.Transport{DisableKeepAlives: true}
		client := &http.Client{Transport: tr, Timeout: 30 * time.Second}
		clientDone := make(chan struct{})
		defer func() {
			cancel()
			tr.CloseIdleConnections()
			select {
			case <-clientDone:
			case <-time.After(3 * time.Second):
			}
		}()
		go func() {
			defer close(clientDone)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+"/sub?target=mihomo", strings.NewReader(largeBody))
			resp, err := client.Do(req)
			if err == nil && resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()

		var sc *deadlineSpyConn
		findDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(findDeadline) {
			ln.mu.Lock()
			if len(ln.conns) > before {
				sc = ln.conns[before]
			}
			ln.mu.Unlock()
			if sc != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if sc == nil {
			t.Fatal("slow-sink connection was not accepted within 3s")
		}

		// 等 handler 真正进入底层 socket 写（此时它仍持有全局与客户端名额）。
		select {
		case <-sc.firstWriteCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("handler did not start socket write within 3s; writeDeadlines=%v", sc.writeDeadlinesSnapshot())
		}
		sc.mu.Lock()
		w0 := sc.firstWriteAt
		sc.mu.Unlock()

		slotCounts := func() (int, int) {
			semLen := len(gate.sem)
			clients := gateClientSnapshot(gate)
			return semLen, clients["127.0.0.1"]
		}

		// 1) 名额已被占用。
		if semLen, clientCnt := slotCounts(); semLen != 1 || clientCnt != 1 {
			t.Fatalf("expected slot occupied at write start, got sem=%d client=%d; writeDeadlines=%v", semLen, clientCnt, sc.writeDeadlinesSnapshot())
		}

		// 2) 注入收紧时限到达之前，名额仍必须被占用（在首次写后 120ms 检查，距 500ms 时限尚有约 380ms 余量）。
		if d := time.Until(w0.Add(120 * time.Millisecond)); d > 0 {
			time.Sleep(d)
		}
		if semLen, clientCnt := slotCounts(); semLen != 1 || clientCnt != 1 {
			t.Fatalf("slot released BEFORE tightened write timeout (after %v, timeout=%v): sem=%d client=%d; writeDeadlines=%v",
				time.Since(w0), injectedTimeout, semLen, clientCnt, sc.writeDeadlinesSnapshot())
		}

		// 3) 收紧时限之后名额释放，直接观测 gate.sem 与 clients，不依赖 client.Do 返回时间。
		releaseDeadline := time.Now().Add(10 * time.Second)
		released := false
		for time.Now().Before(releaseDeadline) {
			semLen, clientCnt := slotCounts()
			// clients map 在归零时删键：只有确认该客户端计数已移除才算完整释放。
			if semLen == 0 && clientCnt == 0 {
				released = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !released {
			semLen, clientCnt := slotCounts()
			t.Fatalf("slot not released after write timeout within 10s: sem=%d client=%d; writeDeadlines=%v", semLen, clientCnt, sc.writeDeadlinesSnapshot())
		}
		if sinceWrite := time.Since(w0); sinceWrite < injectedTimeout-50*time.Millisecond {
			t.Fatalf("slot released too early: %v after write start (< %v); writeDeadlines=%v", sinceWrite, injectedTimeout, sc.writeDeadlinesSnapshot())
		}
	})

	t.Run("no residual deadline on reused keep-alive conn and non-zero deadline for end chunk", func(t *testing.T) {
		testWriteTimeoutNanos.Store(int64(300 * time.Millisecond))
		defer testWriteTimeoutNanos.Store(0)

		var bodyBuilder strings.Builder
		for i := 0; i < 500; i++ {
			fmt.Fprintf(&bodyBuilder, "ss://%s@1.2.3.4:8388#node-%d\n", ssB64, i)
		}
		largeBody := bodyBuilder.String()

		ln.mu.Lock()
		before := len(ln.conns)
		ln.mu.Unlock()

		tr := &http.Transport{MaxIdleConns: 2, MaxIdleConnsPerHost: 1}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		doOne := func() {
			resp, err := client.Post("http://"+ln.Addr().String()+"/sub?target=mihomo", "text/plain", strings.NewReader(largeBody))
			if err != nil {
				t.Fatalf("POST failed: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200, got %d", resp.StatusCode)
			}
		}
		doOne()
		// 睡眠超过注入的 300ms 收紧写超时，随后复用同一 keep-alive 连接发第 2 个请求。
		time.Sleep(400 * time.Millisecond)
		doOne()

		ln.mu.Lock()
		newConns := len(ln.conns) - before
		var allWDLs []time.Time
		for _, sc := range ln.conns[before:] {
			sc.mu.Lock()
			allWDLs = append(allWDLs, sc.writeDeadlines...)
			sc.mu.Unlock()
		}
		ln.mu.Unlock()
		if newConns != 1 {
			t.Fatalf("expected 2 requests to share 1 keep-alive connection, got %d new conns", newConns)
		}
		// 大响应 body 写入与 finishRequest 的结束分块都会触发底层 Write，每次写时 deadline 都必须非零。
		if len(allWDLs) < 2 {
			t.Fatalf("expected multiple socket writes (body and end chunk), got %d", len(allWDLs))
		}
		for i, dl := range allWDLs {
			if dl.IsZero() {
				t.Fatalf("socket write #%d happened with zero write deadline (residual/end-chunk unprotected): %v", i, allWDLs)
			}
		}
	})
}

func TestGatePreCanceledContextNeverRunsHandler(t *testing.T) {
	gate := newConvertConcurrencyGate(convertMaxConcurrent)
	var nextCalls atomic.Int64
	h := gate.wrapFunc(func(w http.ResponseWriter, r *http.Request) { nextCalls.Add(1) })

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			req := httptest.NewRequest(http.MethodPost, "/sub", strings.NewReader("x")).WithContext(ctx)
			req.RemoteAddr = "203.0.113.200:" + strconv.Itoa(10000+i)
			h(httptest.NewRecorder(), req)
		}(i)
	}
	wg.Wait()
	if n := nextCalls.Load(); n != 0 {
		t.Fatalf("%d of 64 pre-canceled requests still executed business handler", n)
	}
	if len(gate.sem) != 0 {
		t.Fatalf("global sem not empty after canceled requests: %d", len(gate.sem))
	}
}

func TestGatePerClientWaiterLimit(t *testing.T) {
	if convertPerClientMaxWaiters != 16 {
		t.Fatalf("expected convertPerClientMaxWaiters = 16, got %d", convertPerClientMaxWaiters)
	}
	gate := newConvertConcurrencyGate(64)
	gate.perClientMax = 2
	gate.wait = 5 * time.Second

	releaseActive := make(chan struct{})
	var activeWG sync.WaitGroup
	h := gate.wrapFunc(func(w http.ResponseWriter, r *http.Request) { <-releaseActive })

	for i := 0; i < gate.perClientMax; i++ {
		activeWG.Add(1)
		go func(i int) {
			defer activeWG.Done()
			r := httptest.NewRequest(http.MethodGet, "/sub", nil)
			r.RemoteAddr = "203.0.113.210:" + strconv.Itoa(20000+i)
			h(httptest.NewRecorder(), r)
		}(i)
	}
	waitUntil(t, 1*time.Second, func() bool { return len(gate.sem) == gate.perClientMax })

	waiterCtx, cancelWaiters := context.WithCancel(context.Background())
	var waiterWG sync.WaitGroup
	for i := 0; i < convertPerClientMaxWaiters; i++ {
		waiterWG.Add(1)
		go func(i int) {
			defer waiterWG.Done()
			r := httptest.NewRequest(http.MethodGet, "/sub", nil).WithContext(waiterCtx)
			r.RemoteAddr = "203.0.113.210:" + strconv.Itoa(30000+i)
			h(httptest.NewRecorder(), r)
		}(i)
	}
	waitUntil(t, 2*time.Second, func() bool {
		gate.mu.Lock()
		defer gate.mu.Unlock()
		return gate.waiting["203.0.113.210"] == convertPerClientMaxWaiters
	})
	if got := len(gate.sem); got != gate.perClientMax {
		t.Fatalf("per-client waiters must not occupy global slots, sem=%d want %d", got, gate.perClientMax)
	}

	start := time.Now()
	recOverflow := httptest.NewRecorder()
	rOver := httptest.NewRequest(http.MethodGet, "/sub", nil)
	rOver.RemoteAddr = "203.0.113.210:39999"
	h(recOverflow, rOver)
	if recOverflow.Code != http.StatusServiceUnavailable || recOverflow.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 503 + Retry-After when waiter queue full, got %d", recOverflow.Code)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("overflow waiter did not fail fast: %v", elapsed)
	}

	rOther := httptest.NewRequest(http.MethodGet, "/sub", nil)
	rOther.RemoteAddr = "203.0.113.211:1000"
	otherDone := make(chan struct{})
	go func() {
		defer close(otherDone)
		h(httptest.NewRecorder(), rOther)
	}()
	waitUntil(t, 1*time.Second, func() bool { return len(gate.sem) == gate.perClientMax+1 })

	cancelWaiters()
	waiterWG.Wait()
	close(releaseActive)
	activeWG.Wait()
	select {
	case <-otherDone:
	case <-time.After(2 * time.Second):
		t.Fatal("other client request did not finish")
	}
	if clients := gateClientSnapshot(gate); len(clients) != 0 {
		t.Fatalf("clients map not empty after cleanup: %v", clients)
	}
	gate.mu.Lock()
	waitingLen := len(gate.waiting)
	gate.mu.Unlock()
	if waitingLen != 0 {
		t.Fatalf("waiting map not empty after cleanup: %v", gate.waiting)
	}
	if len(gate.sem) != 0 {
		t.Fatalf("sem not empty after cleanup: %d", len(gate.sem))
	}
}
