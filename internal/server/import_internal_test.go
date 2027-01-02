package server

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"subconverter/internal/model"
	"subconverter/internal/profile"
)

func TestImportCacheReserveConcurrentOnce(t *testing.T) {
	var c importCache
	id, err := c.put("owner-a", profile.ProfileBase{Target: "mihomo", Name: "a", Settings: "a: 1"})
	if err != nil {
		t.Fatal(err)
	}
	const n = 32
	var success atomic.Int32
	var busy atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if i%2 == 0 {
				// 预览只读：即使正在被占用也能读，不独占。
				if _, ok := c.get("owner-a", id); ok {
					c.get("owner-a", id)
				}
				return
			}
			_, rerr := c.reserve("owner-a", id)
			switch {
			case rerr == nil:
				success.Add(1)
				// 在首个请求提交前停留，让其他并发请求撞上占用态。
				time.Sleep(20 * time.Millisecond)
				c.commit("owner-a", id)
			case errors.Is(rerr, errImportBusy):
				busy.Add(1)
			case errors.Is(rerr, errImportExpired):
			default:
				t.Errorf("unexpected reserve error: %v", rerr)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := success.Load(); got != 1 {
		t.Fatalf("reserve successes = %d, want 1", got)
	}
	if busy.Load() == 0 {
		t.Fatalf("expected concurrent callers to observe errImportBusy")
	}
	if _, ok := c.get("owner-a", id); ok {
		t.Fatal("committed item still readable")
	}
	if _, err := c.reserve("owner-a", id); !errors.Is(err, errImportExpired) {
		t.Fatalf("reserve after commit = %v, want errImportExpired", err)
	}
}

func TestImportCacheConcurrentSaveAfterFailure(t *testing.T) {
	var c importCache
	id, _ := c.put("o", profile.ProfileBase{Target: "mihomo", Settings: "x: 1"})
	// 多轮“成功一次后归还失败项”模拟保存失败后可重试。
	for round := 0; round < 20; round++ {
		_, err := c.reserve("o", id)
		if err != nil {
			t.Fatalf("round %d reserve: %v", round, err)
		}
		if _, err := c.reserve("o", id); !errors.Is(err, errImportBusy) {
			t.Fatalf("round %d second reserve = %v, want errImportBusy", round, err)
		}
		c.release("o", id)
	}
	// 多 goroutine 竞争失败释放与成功提交，恰好一次 commit 后销毁。
	var committed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				if _, err := c.reserve("o", id); err != nil {
					return
				}
				if i%4 == 0 {
					c.commit("o", id)
					committed.Add(1)
					return
				}
				c.release("o", id)
				time.Sleep(time.Millisecond)
			}
		}(i)
	}
	wg.Wait()
	if committed.Load() != 1 {
		t.Fatalf("committed = %d, want 1", committed.Load())
	}
	if _, ok := c.get("o", id); ok {
		t.Fatal("item present after commit")
	}
}

func TestImportCacheReservedLifecycleInterruptions(t *testing.T) {
	t.Run("ttl expires while reserved", func(t *testing.T) {
		var c importCache
		id, _ := c.put("o", profile.ProfileBase{Target: "mihomo", Settings: "x: 1"})
		if _, err := c.reserve("o", id); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		c.items[0].expires = time.Now().Add(-time.Second)
		c.mu.Unlock()
		// 定时器到期回调（burn）与 release 都不应让已过期项复活。
		c.burn("o", id)
		c.release("o", id)
		if _, ok := c.get("o", id); ok {
			t.Fatal("expired reserved item resurrected after release")
		}
		if _, err := c.reserve("o", id); !errors.Is(err, errImportExpired) {
			t.Fatalf("reserve = %v, want errImportExpired", err)
		}
		if c.bytes != 0 || len(c.items) != 0 {
			t.Fatalf("cache not empty: len=%d bytes=%d", len(c.items), c.bytes)
		}
	})

	t.Run("ttl timer fires naturally while reserved", func(t *testing.T) {
		var c importCache
		id, _ := c.put("o", profile.ProfileBase{Target: "mihomo", Settings: "x: 1"})
		if _, err := c.reserve("o", id); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		c.items[0].timer.Reset(10 * time.Millisecond)
		c.mu.Unlock()
		time.Sleep(60 * time.Millisecond)
		c.release("o", id)
		if _, ok := c.get("o", id); ok {
			t.Fatal("item resurrected after natural TTL expiry")
		}
		if c.bytes != 0 {
			t.Fatalf("bytes = %d, want 0", c.bytes)
		}
	})

	t.Run("delete while reserved", func(t *testing.T) {
		var c importCache
		id, _ := c.put("o", profile.ProfileBase{Target: "mihomo", Settings: "x: 1"})
		base, err := c.reserve("o", id)
		if err != nil || base.Settings != "x: 1" {
			t.Fatalf("reserve base=%q err=%v", base.Settings, err)
		}
		c.burn("o", id)
		c.release("o", id)
		if _, ok := c.get("o", id); ok {
			t.Fatal("deleted item resurrected after release")
		}
	})

	t.Run("evicted by owner quota and global cap while reserved", func(t *testing.T) {
		var c importCache
		id0, _ := c.put("o", profile.ProfileBase{Target: "mihomo", Settings: "0"})
		if _, err := c.reserve("o", id0); err != nil {
			t.Fatal(err)
		}
		// 同一用户再导入 3 份，把占用的第 1 份挤出。
		for i := 0; i < maxImportsPerOwner; i++ {
			if _, err := c.put("o", profile.ProfileBase{Target: "mihomo", Settings: strings.Repeat("a", i+1)}); err != nil {
				t.Fatal(err)
			}
		}
		c.release("o", id0)
		if _, ok := c.get("o", id0); ok {
			t.Fatal("owner-evicted item resurrected")
		}

		// 全局条目上限：其他用户占满缓存时，占用的旧项也可能被挤出。
		c2id, _ := c.put("other", profile.ProfileBase{Target: "mihomo", Settings: "k"})
		if _, err := c.reserve("other", c2id); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < maxImportCacheItems+10; i++ {
			_, _ = c.put(fmt.Sprintf("owner-%d", i), profile.ProfileBase{Target: "mihomo", Settings: "s"})
		}
		c.release("other", c2id)
		if _, ok := c.get("other", c2id); ok {
			t.Fatal("globally evicted item resurrected")
		}
		if len(c.items) > maxImportCacheItems {
			t.Fatalf("len(items) = %d, want <= %d", len(c.items), maxImportCacheItems)
		}
	})
}

func TestImportCacheLimitsAndMemoryRelease(t *testing.T) {
	var c importCache
	// 同一用户最多 3 份。
	var lastID string
	for i := 0; i < 6; i++ {
		id, err := c.put("u", profile.ProfileBase{Target: "mihomo", Name: "n", Settings: strings.Repeat("x", 100)})
		if err != nil {
			t.Fatal(err)
		}
		lastID = id
	}
	if len(c.items) != maxImportsPerOwner {
		t.Fatalf("per-owner items = %d, want %d", len(c.items), maxImportsPerOwner)
	}
	if _, ok := c.get("u", lastID); !ok {
		t.Fatal("newest item missing")
	}

	// 大小计入固定开销。
	it := c.items[0]
	wantSize := importItemOverhead + len(it.base.Settings) + len(it.base.Name) + len(it.base.Target)
	if it.size() != wantSize || c.bytes != wantSize*len(c.items) {
		t.Fatalf("size accounting mismatch: it=%d want=%d total=%d", it.size(), wantSize, c.bytes)
	}

	// 移除中间元素后，空出的尾部槽位置 nil，bytes 与存活项一致。
	c.removeLocked(0)
	if len(c.items) != maxImportsPerOwner-1 {
		t.Fatalf("len after remove = %d", len(c.items))
	}
	full := c.items[:cap(c.items)]
	if full[len(c.items)] != nil {
		t.Fatal("backing array tail slot not nil")
	}
	sum := 0
	for _, item := range c.items {
		if item == nil {
			t.Fatal("nil item inside live range")
		}
		sum += item.size()
	}
	if c.bytes != sum {
		t.Fatalf("bytes = %d, sum = %d", c.bytes, sum)
	}

	// 全局条目上限与字节上限下记账保持一致。
	for i := 0; i < maxImportCacheItems*2; i++ {
		_, _ = c.put(fmt.Sprintf("g%d", i), profile.ProfileBase{Target: "mihomo", Settings: strings.Repeat("b", 1024)})
	}
	if len(c.items) > maxImportCacheItems || c.bytes > maxImportCacheBytes {
		t.Fatalf("limits exceeded: len=%d bytes=%d", len(c.items), c.bytes)
	}
	sum = 0
	for _, item := range c.items {
		sum += item.size()
	}
	if c.bytes != sum {
		t.Fatalf("after eviction bytes=%d sum=%d", c.bytes, sum)
	}
	for i := len(c.items); i < cap(c.items); i++ {
		if c.items[:cap(c.items)][i] != nil {
			t.Fatalf("slot %d beyond len not nil", i)
		}
	}
}

func TestConvertParamsCrossTargetCleansModules(t *testing.T) {
	cloneMods := func(m *profile.ProfileModules) string {
		return fmt.Sprintf("%+v", *m) + fmt.Sprintf("%v", func() [][]string {
			out := make([][]string, len(m.Groups))
			for i, g := range m.Groups {
				out[i] = append([]string(nil), g.Members...)
			}
			return out
		}())
	}

	t.Run("surge to mihomo", func(t *testing.T) {
		prof := profile.Profile{
			Target: "surge", Ver: 6, Template: "default", URLs: []string{"http://example.com/sub"},
			Modules: &profile.ProfileModules{
				Groups: []profile.ProxyGroupSpec{
					{Name: "智能", Type: "smart", Members: []string{"A", "B"}, Extra: "policy-path=https://example.com/g"},
					{Name: "条件", Type: "subnet", Members: []string{"default = 节点A", "SSID:MyHome = 节点B", "other=节点A", "\"Home Wi-Fi\"=DIRECT", "纯策略"}, Extra: "foo=bar"},
					{Name: "普通", Type: "select", Members: []string{"A", "B"}, Extra: "icon-url=https://example.com/i.png"},
				},
				Rules: []profile.RoutingRuleSpec{
					{Type: "DOMAIN", Value: "a.example", Policy: "智能", Options: "extended-matching"},
					{Type: "JSON", Value: `{"ip_is_private":true,"outbound":"direct"}`, Policy: "普通"},
					{Type: "MATCH", Policy: "普通"},
				},
			},
		}
		before := cloneMods(prof.Modules)
		p, err := convertParamsFromProfile(prof, "mihomo", url.Values{"target": []string{"mihomo"}})
		if err != nil {
			t.Fatal(err)
		}
		if cloneMods(prof.Modules) != before {
			t.Fatalf("saved profile modules mutated: %s != %s", cloneMods(prof.Modules), before)
		}
		if p.Modules.Groups[0].Type != "url-test" || p.Modules.Groups[0].Extra != "" {
			t.Fatalf("smart group = %+v", p.Modules.Groups[0])
		}
		cond := p.Modules.Groups[1]
		if cond.Type != "select" || cond.Extra != "" || fmt.Sprint(cond.Members) != "[节点A 节点B DIRECT 纯策略]" {
			t.Fatalf("subnet group = %+v", cond)
		}
		if p.Modules.Groups[2].Extra != "" || p.Modules.Groups[2].Type != "select" {
			t.Fatalf("select group extra not cleared: %+v", p.Modules.Groups[2])
		}
		if len(p.Modules.Rules) != 2 || p.DroppedJSONRules != 1 || p.Modules.Rules[0].Options != "" {
			t.Fatalf("rules = %+v droppedJSON=%d", p.Modules.Rules, p.DroppedJSONRules)
		}
	})

	t.Run("quanx to surge", func(t *testing.T) {
		prof := profile.Profile{
			Target: "quanx", Ver: 6, Template: "default", URLs: []string{"http://example.com/sub"},
			Modules: &profile.ProfileModules{
				Groups: []profile.ProxyGroupSpec{
					{Name: "哈希", Type: "dest-hash", Members: []string{"A", "B"}, Extra: "img-url=x"},
					{Name: "无线", Type: "ssid", Members: []string{"DIRECT", "蜂窝策略", "Home:节点A", "My:Home:节点B", "Office:节点A"}},
				},
				Rules: []profile.RoutingRuleSpec{{Type: "MATCH", Policy: "哈希", Options: "force-cellular"}},
			},
		}
		p, err := convertParamsFromProfile(prof, "", url.Values{"target": []string{"surge"}})
		if err != nil {
			t.Fatal(err)
		}
		if p.Modules.Groups[0].Type != "load-balance" || p.Modules.Groups[0].Extra != "" {
			t.Fatalf("dest-hash group = %+v", p.Modules.Groups[0])
		}
		ssid := p.Modules.Groups[1]
		if ssid.Type != "select" || fmt.Sprint(ssid.Members) != "[DIRECT 蜂窝策略 节点A 节点B]" {
			t.Fatalf("quanx ssid members = %v", ssid.Members)
		}
		if len(p.Modules.Rules) != 1 || p.Modules.Rules[0].Options != "" {
			t.Fatalf("rules = %+v", p.Modules.Rules)
		}
	})

	t.Run("loon ssid to surge", func(t *testing.T) {
		prof := profile.Profile{
			Target: "loon", Template: "default", URLs: []string{"http://example.com/sub"},
			Modules: &profile.ProfileModules{
				Groups: []profile.ProxyGroupSpec{{Name: "ssid", Type: "ssid", Members: []string{"cellular=DIRECT", "\"Home Wi-Fi\"=节点A", "other=节点A"}}},
				Rules:  []profile.RoutingRuleSpec{{Type: "FINAL", Policy: "ssid"}},
			},
		}
		p, err := convertParamsFromProfile(prof, "", url.Values{"target": []string{"surge"}})
		if err != nil {
			t.Fatal(err)
		}
		if p.Modules.Groups[0].Type != "select" || fmt.Sprint(p.Modules.Groups[0].Members) != "[DIRECT 节点A]" {
			t.Fatalf("loon ssid = %+v", p.Modules.Groups[0])
		}
	})

	t.Run("surge v5 to v6 same target untouched", func(t *testing.T) {
		prof := profile.Profile{
			Target: "surge", Ver: 5, Template: "default", URLs: []string{"http://example.com/sub"},
			Modules: &profile.ProfileModules{
				Groups: []profile.ProxyGroupSpec{{Name: "智能", Type: "smart", Members: []string{"A"}, Extra: "keep=1"}},
				Rules: []profile.RoutingRuleSpec{
					{Type: "JSON", Value: `{"x":1}`, Policy: "智能"},
					{Type: "DOMAIN", Value: "b.example", Policy: "智能", Options: "extended-matching"},
				},
			},
		}
		p, err := convertParamsFromProfile(prof, "", url.Values{"target": []string{"surge"}, "ver": []string{"6"}})
		if err != nil {
			t.Fatal(err)
		}
		if p.Target != model.TargetSurge || p.Ver != model.SurgeVer6 {
			t.Fatalf("target/ver = %v/%v", p.Target, p.Ver)
		}
		if p.Modules.Groups[0].Extra != "keep=1" || p.Modules.Groups[0].Type != "smart" || p.Modules.Rules[1].Options != "extended-matching" || p.DroppedJSONRules != 0 || len(p.Modules.Rules) != 2 {
			t.Fatalf("same-target override changed modules: %+v", p.Modules)
		}
	})
}

func TestConvertParamsCrossTargetDNSFlag(t *testing.T) {
	prof := profile.Profile{
		Target: "mihomo", Template: "balanced", URLs: []string{"http://example.com/sub"},
		Modules: &profile.ProfileModules{DNS: "enable: true\nnameserver: [192.0.2.1]"},
	}
	p, err := convertParamsFromProfile(prof, "", url.Values{"target": []string{"surge"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Modules.DNS != "" || !p.DropTargetDNS {
		t.Fatalf("mihomo->surge dns=%q drop=%v", p.Modules.DNS, p.DropTargetDNS)
	}
	if prof.Modules.DNS != "enable: true\nnameserver: [192.0.2.1]" {
		t.Fatal("original profile DNS mutated")
	}

	s := profile.Profile{
		Target: "surfboard", Template: "default", URLs: []string{"http://example.com/sub"},
		Modules: &profile.ProfileModules{DNS: "dns-server = 9.9.9.9"},
	}
	p, err = convertParamsFromProfile(s, "", url.Values{"target": []string{"surge"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Modules.DNS != "dns-server = 9.9.9.9" || p.DropTargetDNS {
		t.Fatalf("surfboard->surge dns=%q drop=%v, want preserved without degrade", p.Modules.DNS, p.DropTargetDNS)
	}

	// 兼容目标但 DNS 文本含区段注入（不符合现有 INI 键规则）时也清空降级。
	badS := s
	badS.Modules = &profile.ProfileModules{DNS: "dns-server = 9.9.9.9\n[General]"}
	p, err = convertParamsFromProfile(badS, "", url.Values{"target": []string{"surge"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Modules.DNS != "" || !p.DropTargetDNS {
		t.Fatalf("incompatible section header in INI dns kept: %q", p.Modules.DNS)
	}

	// 空 DNS 跨目标不计 dns_target_dropped 降级。
	e := profile.Profile{Target: "mihomo", Template: "balanced", URLs: []string{"http://example.com/sub"}}
	p, err = convertParamsFromProfile(e, "", url.Values{"target": []string{"surge"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.DropTargetDNS {
		t.Fatal("empty DNS should not trigger DropTargetDNS")
	}
}
