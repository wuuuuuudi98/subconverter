package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"subconverter/internal/emit"
	"subconverter/internal/fetch"
	"subconverter/internal/parser"
	"subconverter/internal/profile"
)

const (
	maxImportBytes       = 4 << 20
	importTTL            = 30 * time.Minute
	maxImportsPerOwner   = 3
	maxImportCacheBytes  = 32 << 20
	maxImportCacheItems  = 256
	importItemOverhead   = 1024 // 条目结构体、计时器等固定开销估算
	staticNodesSeparator = "#----"
)

var (
	errImportExpired          = errors.New("导入的配置已过期或已使用，请重新导入")
	errImportBusy             = errors.New("导入的配置正在保存中，请稍候重试")
	errImportedModulesMissing = errors.New("导入模板缺少节点组或分流规则（sing-box 模板可无节点组），请补齐后再保存")
)

// moduleInputError 携带 ErrInvalidInput 语义但 Error() 仅返回具体中文原因，供 mapProfileErr 映射 400 原文。
type moduleInputError struct{ msg string }

func (e *moduleInputError) Error() string { return e.msg }
func (e *moduleInputError) Unwrap() error { return profile.ErrInvalidInput }

// cleanModulesInput 导入、预览、保存共用的模块清洗校验；导入模板额外要求与保存一致的节点组与规则。
func cleanModulesInput(in *profile.ProfileInput) error {
	target := in.Target
	if in.Base != nil && in.Base.Target != "" {
		target = in.Base.Target
	}
	cleaned, err := profile.CleanModules(in.Modules, target)
	if err != nil {
		return err
	}
	dns := ""
	if cleaned != nil {
		dns = cleaned.DNS
	}
	dnsTarget := target
	if t := strings.ToLower(strings.TrimSpace(target)); t == "" || t == "auto" {
		dnsTarget = "mihomo"
	}
	if err := emit.CheckModuleDNS(dnsTarget, dns); err != nil {
		return &moduleInputError{msg: err.Error()}
	}
	if strings.TrimSpace(in.Template) == profile.ImportedTemplate {
		if cleaned == nil || in.Base == nil ||
			(len(cleaned.Groups) == 0 && in.Base.Target != "singbox") || len(cleaned.Rules) == 0 {
			return errImportedModulesMissing
		}
	}
	in.Modules = cleaned
	return nil
}

// staticNodesTooLargeMsg 导入、预览、保存共用同一超限提示与上限常量。
func staticNodesTooLargeMsg() string {
	return fmt.Sprintf("自建节点文档超过 %d KiB 大小上限，建议改用订阅链接添加节点或精简自建节点内容", profile.MaxStaticNodesBytes>>10)
}

func profileModulesFromEmit(m emit.TemplateModules) *profile.ProfileModules {
	pm := &profile.ProfileModules{DNS: m.DNS}
	for _, g := range m.Groups {
		pm.Groups = append(pm.Groups, profile.ProxyGroupSpec{
			Name: g.Name, Type: g.Type, Members: append([]string(nil), g.Members...),
			URL: g.URL, Interval: g.Interval, Tolerance: g.Tolerance, Extra: g.Extra,
		})
	}
	for _, r := range m.Rules {
		pm.Rules = append(pm.Rules, profile.RoutingRuleSpec{
			Type: r.Type, Value: r.Value, Policy: r.Policy, NoResolve: r.NoResolve,
			Behavior: r.Behavior, Format: r.Format, Options: r.Options,
		})
	}
	return pm
}

type importItem struct {
	id, owner string
	base      profile.ProfileBase
	expires   time.Time
	timer     *time.Timer
	reserved  bool
}

func (it *importItem) size() int {
	return importItemOverhead + len(it.base.Settings) + len(it.base.Name) + len(it.base.Target)
}

// importCache 暂存用户选作模板的配置。只在内存中保留，保存方案、放弃或超时后立即删除。
type importCache struct {
	mu    sync.Mutex
	items []*importItem // 按导入先后排列
	bytes int
}

func (c *importCache) removeLocked(i int) {
	it := c.items[i]
	if it.timer != nil {
		it.timer.Stop()
	}
	c.bytes -= it.size()
	copy(c.items[i:], c.items[i+1:])
	c.items[len(c.items)-1] = nil
	c.items = c.items[:len(c.items)-1]
}

func (c *importCache) put(owner string, base profile.ProfileBase) (string, error) {
	size := importItemOverhead + len(base.Settings) + len(base.Name) + len(base.Target)
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	owned := 0
	for _, it := range c.items {
		if it.owner == owner {
			owned++
		}
	}
	for i := 0; owned >= maxImportsPerOwner && i < len(c.items); {
		if c.items[i].owner == owner {
			c.removeLocked(i)
			owned--
			continue
		}
		i++
	}
	for len(c.items) > 0 && (c.bytes+size > maxImportCacheBytes || len(c.items) >= maxImportCacheItems) {
		c.removeLocked(0)
	}
	it := &importItem{id: id, owner: owner, base: base, expires: time.Now().Add(importTTL)}
	it.timer = time.AfterFunc(importTTL, func() { c.burn(owner, id) })
	c.items = append(c.items, it)
	c.bytes += size
	return id, nil
}

func (c *importCache) get(owner, id string) (profile.ProfileBase, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, it := range c.items {
		if it.id == id && it.owner == owner && time.Now().Before(it.expires) {
			return it.base, true
		}
	}
	return profile.ProfileBase{}, false
}

// reserve 原子占用一条缓存，防止并发保存两次都成功；预览走只读 get 不占用。
func (c *importCache) reserve(owner, id string) (profile.ProfileBase, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, it := range c.items {
		if it.id != id || it.owner != owner {
			continue
		}
		if !time.Now().Before(it.expires) {
			c.removeLocked(i)
			return profile.ProfileBase{}, errImportExpired
		}
		if it.reserved {
			return profile.ProfileBase{}, errImportBusy
		}
		it.reserved = true
		return it.base, nil
	}
	return profile.ProfileBase{}, errImportExpired
}

// commit 保存成功后立即销毁缓存。
func (c *importCache) commit(owner, id string) {
	c.burn(owner, id)
}

// release 保存失败时归还占用；若占用期间已被 TTL、DELETE 或挤出移除，则不恢复。
func (c *importCache) release(owner, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, it := range c.items {
		if it.id == id && it.owner == owner {
			it.reserved = false
			return
		}
	}
}

func (c *importCache) burn(owner, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, it := range c.items {
		if it.id == id && it.owner == owner {
			c.removeLocked(i)
			return
		}
	}
}

// resolveBase 为使用导入配置的方案找到其余设置：优先取本次导入，其次沿用已保存方案中的。
// reserveImport 为真时原子预留 ImportID，返回的回调用于保存后 commit(true) 或失败/校验不通过时 release(false)。
func (eh *expertHandler) resolveBase(owner, profileID string, in *profile.ProfileInput, reserveImport bool) (finish func(ok bool), err error) {
	in.Base = nil
	reservedID := ""
	cleanup := func() {}
	if strings.TrimSpace(in.Template) != profile.ImportedTemplate {
		return nil, nil
	}
	if in.ImportID != "" {
		if reserveImport {
			base, rerr := eh.imports.reserve(owner, in.ImportID)
			if rerr != nil {
				return nil, rerr
			}
			reservedID = in.ImportID
			cleanup = func() { eh.imports.release(owner, reservedID) }
			in.Base = &base
		} else {
			base, ok := eh.imports.get(owner, in.ImportID)
			if !ok {
				return nil, errImportExpired
			}
			in.Base = &base
		}
	} else if profileID != "" {
		if p, gerr := eh.store.GetProfile(owner, profileID); gerr == nil {
			in.Base = p.Base
		}
	}
	if in.Base == nil {
		cleanup()
		return nil, errImportExpired
	}
	fail := func(e error) (func(bool), error) {
		cleanup()
		return nil, e
	}
	t, err := resolveTargetString(in.Target, "")
	if err != nil {
		return fail(err)
	}
	if string(t) != in.Base.Target {
		return fail(errors.New("目标客户端与导入的配置不一致"))
	}
	if in.BaseSettings != nil {
		if len(*in.BaseSettings) > profile.MaxBaseBytes {
			return fail(errors.New("其他设置超过 256 KB"))
		}
		settings, err := emit.CleanImportedSettings(in.Base.Target, *in.BaseSettings)
		if err != nil {
			return fail(err)
		}
		base := *in.Base
		base.Settings = settings
		in.Base = &base
	}
	if reservedID != "" {
		return func(ok bool) {
			if ok {
				eh.imports.commit(owner, reservedID)
			} else {
				eh.imports.release(owner, reservedID)
			}
		}, nil
	}
	return nil, nil
}

type importRequest struct {
	Content  string `json:"content"`
	Filename string `json:"filename"`
	URL      string `json:"url"`
	Target   string `json:"target"`
}

func (eh *expertHandler) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		writeExpertErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sp, _, ok := eh.authSpace(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodDelete {
		eh.imports.burn(sp.OwnerID, r.URL.Query().Get("id"))
		writeExpertJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if !eh.limiter.Allow(eh.clientIP(r), "import") {
		writeExpertErr(w, http.StatusTooManyRequests, "rate limit exceeded for import")
		return
	}
	// JSON 转义会让正文变长，请求体上限比配置本身放宽。
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*maxImportBytes))
	if err != nil {
		writeExpertErr(w, http.StatusRequestEntityTooLarge, "配置文件超过 4 MB")
		return
	}
	var req importRequest
	if json.Unmarshal(body, &req) != nil {
		writeExpertErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	cfg := eh.cfgMgr.Snapshot()
	raw, name, upload := req.Content, path.Base(strings.ReplaceAll(strings.TrimSpace(req.Filename), "\\", "/")), true
	if src := strings.TrimSpace(req.URL); src != "" {
		if !cfg.AllowGetFetch {
			writeExpertErr(w, http.StatusForbidden, "server-side URL fetch is disabled")
			return
		}
		u, perr := url.Parse(src)
		if perr != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			writeExpertErr(w, http.StatusBadRequest, "url scheme must be http or https")
			return
		}
		res, ferr := fetch.FetchWithOptions(r.Context(), src, upstreamUserAgent(r.Header.Get("User-Agent")), time.Duration(cfg.FetchTimeoutSec)*time.Second, maxImportBytes, fetch.Options{AllowPrivate: cfg.AllowPrivateFetch})
		if ferr != nil {
			code, msg := fetchErrorStatus(ferr)
			writeExpertErr(w, code, msg)
			return
		}
		raw, name, upload = string(res.Body), u.Hostname(), false
	}
	if len(raw) > maxImportBytes {
		writeExpertErr(w, http.StatusRequestEntityTooLarge, "配置文件超过 4 MB")
		return
	}
	if name == "" || name == "." || name == "/" {
		name = "未命名配置"
	}
	if rs := []rune(name); len(rs) > 100 {
		name = string(rs[:100])
	}

	parsed := parser.ParseSubscription(raw)
	if len(parsed.Nodes) > maxConvertNodes {
		writeExpertErr(w, http.StatusRequestEntityTooLarge, "node count exceeds limit")
		return
	}
	names := make([]string, len(parsed.Nodes))
	for i, n := range parsed.Nodes {
		names[i] = n.Name
	}
	imp, err := emit.ImportFullConfig(raw, strings.ToLower(strings.TrimSpace(req.Target)), names)
	if err != nil {
		writeExpertErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if len(imp.Settings) > profile.MaxBaseBytes {
		writeExpertErr(w, http.StatusRequestEntityTooLarge, "配置中节点与规则之外的内容超过 256 KB，无法导入")
		return
	}
	if n := len(imp.Modules.Rules); n > profile.MaxRules {
		writeExpertErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("配置有 %d 条分流规则，超过 %d 条上限", n, profile.MaxRules))
		return
	}
	if n := len(imp.Modules.Groups); n > profile.MaxGroups {
		writeExpertErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("配置有 %d 个节点组，超过 %d 个上限", n, profile.MaxGroups))
		return
	}
	// 导入返回前先按保存口径校验并清洗模块，避免能导入却存不下。
	inp := profile.ProfileInput{
		Target: imp.Target, Template: profile.ImportedTemplate,
		Modules: profileModulesFromEmit(imp.Modules),
		Base:    &profile.ProfileBase{Target: imp.Target},
	}
	if err := cleanModulesInput(&inp); err != nil {
		code, msg := mapProfileErr(err)
		writeExpertErr(w, code, msg)
		return
	}
	modulesOut := inp.Modules

	// 订阅里的节点由“节点来源”继续拉取；只有上传的文件需要把节点带进自建节点文档。
	nodesText, nodeCount := "", 0
	if upload && len(parsed.Nodes) > 0 {
		if !cfg.ExpertAllowStaticNodes {
			imp.Warnings = append(imp.Warnings, "服务器未开放自建节点，文件里的节点没有带入")
		} else if text, rep, lerr := emit.ExportMihomoList(parsed.Nodes); lerr == nil && rep.ExportedNodes > 0 {
			nodesText, nodeCount = staticNodesSeparator+" 来自 "+strings.Join(strings.Fields(name), " ")+"\n"+text, rep.ExportedNodes
			if rep.SkippedNodes > 0 {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("有 %d 个节点无效或协议不受支持，没有带入", rep.SkippedNodes))
			}
		}
	}
	if len(nodesText) > profile.MaxStaticNodesBytes {
		writeExpertErr(w, http.StatusBadRequest, staticNodesTooLargeMsg())
		return
	}
	if parsed.BadLines > 0 {
		imp.Warnings = append(imp.Warnings, fmt.Sprintf("有 %d 个节点无法解析，没有带入", parsed.BadLines))
	}
	id, err := eh.imports.put(sp.OwnerID, profile.ProfileBase{Target: imp.Target, Name: name, Settings: imp.Settings})
	if err != nil {
		writeExpertErr(w, http.StatusInternalServerError, "internal import error")
		return
	}
	writeExpertJSON(w, http.StatusOK, map[string]any{
		"import_id":     id,
		"expires_in":    int(importTTL.Seconds()),
		"name":          name,
		"target":        imp.Target,
		"modules":       modulesOut,
		"settings":      imp.Settings,
		"nodes_text":    nodesText,
		"node_count":    nodeCount,
		"provider_urls": imp.ProviderURLs,
		"kept":          imp.Kept,
		"warnings":      imp.Warnings,
	})
}

// parseStaticNodes 解析自建节点文档。以 #---- 开头的行把文档分段，不同格式的内容可以放在一起。
func parseStaticNodes(text string) parser.ParseResult {
	if !strings.Contains(text, staticNodesSeparator) {
		return parser.ParseSubscription(text)
	}
	var out parser.ParseResult
	var part strings.Builder
	flush := func() {
		if strings.TrimSpace(part.String()) != "" {
			pr := parser.ParseSubscription(part.String())
			out.Nodes = append(out.Nodes, pr.Nodes...)
			out.BadLines += pr.BadLines
		}
		part.Reset()
	}
	for _, ln := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), staticNodesSeparator) {
			flush()
			continue
		}
		part.WriteString(ln)
		part.WriteByte('\n')
	}
	flush()
	return out
}
