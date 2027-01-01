package emit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"subconverter/internal/model"
)

type RuleFetcher func(ctx context.Context, rawURL string) ([]byte, error)

const (
	ruleCacheTTL        = 10 * time.Minute
	ruleCacheMaxEntries = 64
	maxSingleRuleBytes  = 2 << 20
	maxTotalExpandBytes = 8 << 20
	// 单次请求规则展开的共享时间预算：慢上游逐个拉取时避免拖住整个转换请求。
	maxRuleExpandDuration = 45 * time.Second
	// 单次请求规则展开的最大拉取尝试次数（失败同样计次），防止大量坏 URL 反复阻塞。
	maxRuleExpandAttempts = 128
)

type ruleCacheItem struct {
	data      []byte
	expiresAt time.Time
	usedAt    time.Time
}

var ruleBytesCache = struct {
	sync.Mutex
	items map[string]ruleCacheItem
}{items: make(map[string]ruleCacheItem)}

func getCachedRuleBytes(key string) ([]byte, bool) {
	ruleBytesCache.Lock()
	defer ruleBytesCache.Unlock()
	it, ok := ruleBytesCache.items[key]
	if !ok {
		return nil, false
	}
	now := time.Now()
	if now.After(it.expiresAt) {
		delete(ruleBytesCache.items, key)
		return nil, false
	}
	it.usedAt = now
	ruleBytesCache.items[key] = it
	return it.data, true
}

func putCachedRuleBytes(key string, data []byte) {
	if len(data) > maxSingleRuleBytes {
		return
	}
	ruleBytesCache.Lock()
	defer ruleBytesCache.Unlock()
	now := time.Now()
	for k, v := range ruleBytesCache.items {
		if now.After(v.expiresAt) {
			delete(ruleBytesCache.items, k)
		}
	}
	if _, exists := ruleBytesCache.items[key]; !exists && len(ruleBytesCache.items) >= ruleCacheMaxEntries {
		oldestKey := ""
		var oldest time.Time
		for k, v := range ruleBytesCache.items {
			if oldestKey == "" || v.usedAt.Before(oldest) {
				oldestKey, oldest = k, v.usedAt
			}
		}
		if oldestKey != "" {
			delete(ruleBytesCache.items, oldestKey)
		}
	}
	ruleBytesCache.items[key] = ruleCacheItem{data: append([]byte(nil), data...), expiresAt: now.Add(ruleCacheTTL), usedAt: now}
}

type ExpandOptions struct {
	AllowPrivate bool
}

type ruleExpansionSession struct {
	ctx          context.Context
	fetchFn      RuleFetcher
	allowPrivate bool
	deadline     time.Time
	attempts     int
	totalBytes   int
	degraded     int
}

func isHTTPRuleURL(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return false
	}
	return true
}

func isBinaryMRSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		raw = strings.SplitN(raw, "?", 2)[0]
		return strings.HasSuffix(strings.ToLower(raw), ".mrs")
	}
	return strings.HasSuffix(strings.ToLower(u.Path), ".mrs")
}

func (s *ruleExpansionSession) fetch(rawURL string) ([]byte, error) {
	if s.fetchFn == nil || !isHTTPRuleURL(rawURL) || isBinaryMRSURL(rawURL) {
		return nil, errors.New("unsupported rule-set url")
	}
	if s.totalBytes >= maxTotalExpandBytes {
		return nil, errors.New("rule-set expansion size limit exceeded")
	}
	cacheKey := "0\x00" + rawURL
	if s.allowPrivate {
		cacheKey = "1\x00" + rawURL
	}
	data, ok := getCachedRuleBytes(cacheKey)
	if !ok {
		s.attempts++
		if s.attempts > maxRuleExpandAttempts {
			return nil, errors.New("rule-set expansion attempts limit exceeded")
		}
		if s.ctx.Err() != nil || time.Now().After(s.deadline) {
			return nil, errors.New("rule-set expansion time budget exceeded")
		}
		var err error
		data, err = s.fetchFn(s.ctx, rawURL)
		if err != nil {
			return nil, err
		}
		if len(data) > maxSingleRuleBytes {
			s.totalBytes += len(data)
			return nil, errors.New("rule-set exceeds single size limit")
		}
		putCachedRuleBytes(cacheKey, data)
	}
	if len(data) > maxSingleRuleBytes || s.totalBytes+len(data) > maxTotalExpandBytes {
		s.totalBytes += len(data)
		return nil, errors.New("rule-set expansion size limit exceeded")
	}
	s.totalBytes += len(data)
	return data, nil
}

func ExpandRules(ctx context.Context, target model.Target, rendered string, fetchFn RuleFetcher) (string, int) {
	return ExpandRulesWithOptions(ctx, target, rendered, fetchFn, ExpandOptions{})
}

func ExpandRulesWithOptions(ctx context.Context, target model.Target, rendered string, fetchFn RuleFetcher, opts ExpandOptions) (string, int) {
	switch target {
	case model.TargetMihomo, model.TargetSurge, model.TargetSurfboard, model.TargetLoon, model.TargetQuanX:
	default:
		return rendered, 0
	}
	if fetchFn == nil || rendered == "" {
		return rendered, 0
	}
	sctx, cancel := context.WithTimeout(ctx, maxRuleExpandDuration)
	defer cancel()
	s := &ruleExpansionSession{
		ctx:          sctx,
		fetchFn:      fetchFn,
		allowPrivate: opts.AllowPrivate,
		deadline:     time.Now().Add(maxRuleExpandDuration),
	}
	switch target {
	case model.TargetMihomo:
		return s.expandMihomo(rendered)
	case model.TargetSurge, model.TargetSurfboard:
		return s.expandSurgeStyle(rendered, target == model.TargetSurge)
	case model.TargetLoon:
		return s.expandLoon(rendered)
	case model.TargetQuanX:
		return s.expandQuanX(rendered)
	}
	return rendered, 0
}

func normalizeLF(s string) (lines []string) {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

func indentOf(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

func isINISectionHeader(trimmed string) bool {
	return strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")
}

func isBlankOrComment(trimmed string) bool {
	return trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ";")
}

func isTopLevelYAMLLine(line string) bool {
	if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '-' {
		return false
	}
	return !strings.HasPrefix(strings.TrimSpace(line), "#")
}

func containsFold(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), want) {
			return true
		}
	}
	return false
}

func isIPRuleType(rtype string) bool {
	switch strings.ToUpper(rtype) {
	case "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "SRC-IP-CIDR", "DST-IP-CIDR":
		return true
	default:
		return false
	}
}

func yamlScalarText(s string) string {
	var b strings.Builder
	writeYAMLScalar(&b, s)
	return b.String()
}

func unquoteScalarToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	return s
}

func plainRuleLines(body []byte) []string {
	var out []string
	for _, raw := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(raw)
		if isBlankOrComment(s) || s == "---" || s == "..." {
			continue
		}
		if strings.HasPrefix(s, "- ") {
			s = strings.TrimSpace(s[2:])
		}
		s = unquoteScalarToken(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func extractPayloadLines(body []byte) []string {
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "{") || strings.Contains(trimmed, "payload:") {
		var doc map[string]any
		if err := yaml.Unmarshal(body, &doc); err == nil && doc != nil {
			if rawP, ok := doc["payload"]; ok {
				if arr, isArr := rawP.([]any); isArr {
					out := make([]string, 0, len(arr))
					for _, v := range arr {
						if v == nil {
							continue
						}
						s := unquoteScalarToken(strings.TrimSpace(fmt.Sprint(v)))
						if s != "" {
							out = append(out, s)
						}
					}
					return out
				}
			}
		}
	}
	return plainRuleLines(body)
}

func domainPayloadRule(item string) string {
	item = unquoteScalarToken(strings.TrimSpace(item))
	if item == "" {
		return ""
	}
	rtype, val := "DOMAIN-SUFFIX", item
	switch {
	case strings.HasPrefix(item, "+."):
		val = item[2:]
	case strings.HasPrefix(item, "."):
		val = strings.TrimLeft(item, ".")
	case strings.HasPrefix(item, "*."):
		val = strings.TrimLeft(item, "*.")
	case strings.Contains(item, "*"):
		rtype, val = "DOMAIN-WILDCARD", item
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	return rtype + "," + val
}

func isLogicalRuleType(rtype string) bool {
	return rtype == "AND" || rtype == "OR" || rtype == "NOT"
}

func validPortSpec(val string) bool {
	if val == "" {
		return false
	}
	for _, seg := range strings.Split(val, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return false
		}
		if a, b, ok := strings.Cut(seg, "-"); ok {
			p1, err1 := strconv.Atoi(strings.TrimSpace(a))
			p2, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 != nil || err2 != nil || p1 < 1 || p1 > 65535 || p2 < p1 || p2 > 65535 {
				return false
			}
			continue
		}
		p, err := strconv.Atoi(seg)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	return true
}

func validRuleTypeValue(target model.Target, rtype, val string, nested bool) bool {
	if val == "" {
		return false
	}
	rt := strings.ToUpper(strings.TrimSpace(rtype))
	switch target {
	case model.TargetMihomo:
		switch rt {
		case "IP-CIDR", "SRC-IP-CIDR":
			_, err := netip.ParsePrefix(val)
			return err == nil
		case "IP-CIDR6":
			p, err := netip.ParsePrefix(val)
			return err == nil && p.Addr().Is6()
		case "IP-ASN", "SRC-IP-ASN":
			n, err := strconv.Atoi(val)
			return err == nil && n > 0
		case "DST-PORT", "SRC-PORT", "IN-PORT":
			return validPortSpec(val)
		case "DOMAIN", "DOMAIN-SUFFIX", "GEOIP", "SRC-GEOIP", "GEOSITE":
			return !strings.ContainsAny(val, " \t,/()[]")
		case "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
			"IP-SUFFIX", "SRC-IP-SUFFIX",
			"NETWORK", "DSCP", "UID",
			"IN-TYPE", "IN-USER", "IN-NAME",
			"PROCESS-NAME", "PROCESS-NAME-REGEX", "PROCESS-NAME-WILDCARD",
			"PROCESS-PATH", "PROCESS-PATH-REGEX", "PROCESS-PATH-WILDCARD":
			return true
		default:
			return false
		}
	case model.TargetQuanX:
		switch rt {
		case "IP-CIDR":
			_, err := netip.ParsePrefix(val)
			return err == nil
		case "IP-CIDR6", "IP6-CIDR":
			p, err := netip.ParsePrefix(val)
			return err == nil && p.Addr().Is6()
		case "IP-ASN":
			n, err := strconv.Atoi(val)
			return err == nil && n > 0
		case "DOMAIN", "DOMAIN-SUFFIX", "HOST", "HOST-SUFFIX", "GEOIP":
			return !strings.ContainsAny(val, " \t,/()[]")
		case "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "HOST-KEYWORD", "HOST-WILDCARD",
			"USER-AGENT", "URL-REGEX", "URLREGEX":
			return true
		default:
			return false
		}
	case model.TargetSurfboard:
		switch rt {
		case "IP-CIDR":
			_, err := netip.ParsePrefix(val)
			return err == nil
		case "IP-CIDR6":
			p, err := netip.ParsePrefix(val)
			return err == nil && p.Addr().Is6()
		case "IP-ASN":
			n, err := strconv.Atoi(val)
			return err == nil && n > 0
		case "DEST-PORT":
			return validPortSpec(val)
		case "DOMAIN", "DOMAIN-SUFFIX", "GEOIP":
			return !strings.ContainsAny(val, " \t,/()[]")
		case "DOMAIN-SET":
			return !nested && isHTTPRuleURL(val)
		case "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "SRC-IP", "PROTOCOL", "USER-AGENT", "URL-REGEX", "PROCESS-NAME":
			return true
		default:
			return false
		}
	case model.TargetLoon:
		switch rt {
		case "IP-CIDR":
			_, err := netip.ParsePrefix(val)
			return err == nil
		case "IP-CIDR6":
			p, err := netip.ParsePrefix(val)
			return err == nil && p.Addr().Is6()
		case "IP-ASN":
			n, err := strconv.Atoi(val)
			return err == nil && n > 0
		case "DEST-PORT":
			return validPortSpec(val)
		case "DOMAIN", "DOMAIN-SUFFIX", "GEOIP":
			return !strings.ContainsAny(val, " \t,/()[]")
		case "DOMAIN-KEYWORD", "SRC-IP", "PROTOCOL", "USER-AGENT", "URL-REGEX", "SSID", "BSSID", "CELLULAR-RADIO":
			return true
		default:
			return false
		}
	default: // Surge
		switch rt {
		case "IP-CIDR", "SRC-IP-CIDR", "DST-IP-CIDR":
			_, err := netip.ParsePrefix(val)
			return err == nil
		case "IP-CIDR6":
			p, err := netip.ParsePrefix(val)
			return err == nil && p.Addr().Is6()
		case "IP-ASN":
			n, err := strconv.Atoi(val)
			return err == nil && n > 0
		case "DEST-PORT", "SRC-PORT", "IN-PORT":
			return validPortSpec(val)
		case "DOMAIN", "DOMAIN-SUFFIX", "GEOIP":
			return !strings.ContainsAny(val, " \t,/()[]")
		case "DOMAIN-SET":
			return !nested && isHTTPRuleURL(val)
		case "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
			"SRC-IP", "PROTOCOL", "USER-AGENT", "URL-REGEX",
			"PROCESS-NAME", "SUBNET", "CELLULAR-RADIO", "DEVICE-NAME", "SSID", "BSSID", "ROUTER", "HOSTNAME-TYPE", "SCRIPT":
			return true
		default:
			return false
		}
	}
}

func validLogicalExpr(target model.Target, rtype, expr string, depth int) bool {
	if depth > 16 || len(expr) < 2 || expr[0] != '(' || expr[len(expr)-1] != ')' {
		return false
	}
	inner := strings.TrimSpace(expr[1 : len(expr)-1])
	if inner == "" {
		return false
	}
	subs, ok := splitRuleTopLevelCSV(inner)
	if !ok || len(subs) == 0 {
		return false
	}
	if rtype == "NOT" && len(subs) != 1 {
		return false
	}
	if (rtype == "AND" || rtype == "OR") && len(subs) < 2 {
		return false
	}
	for _, sub := range subs {
		sub = strings.TrimSpace(sub)
		if len(sub) < 2 || sub[0] != '(' || sub[len(sub)-1] != ')' {
			return false
		}
		subRule := strings.TrimSpace(sub[1 : len(sub)-1])
		if !validRuleCondition(target, subRule, depth+1) {
			return false
		}
	}
	return true
}

func validRuleCondition(target model.Target, item string, depth int) bool {
	firstComma := strings.IndexByte(item, ',')
	if firstComma <= 0 {
		return false
	}
	rtype := strings.ToUpper(strings.TrimSpace(item[:firstComma]))
	if rtype == "" {
		return false
	}
	if isLogicalRuleType(rtype) {
		parts, ok := splitRuleTopLevelCSV(item)
		if !ok || len(parts) < 2 {
			return false
		}
		return validLogicalExpr(target, rtype, strings.TrimSpace(parts[1]), depth)
	}
	if rtype == "URL-REGEX" || rtype == "URLREGEX" {
		if target == model.TargetMihomo {
			return false
		}
		return strings.TrimSpace(item[firstComma+1:]) != ""
	}
	parts := splitCSVFields(item)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	return validRuleTypeValue(target, rtype, strings.TrimSpace(parts[1]), true)
}

func parseSinglePlainRule(target model.Target, item, policy string, keepNoResolve, ruleNoResolve bool) (string, bool) {
	firstComma := strings.IndexByte(item, ',')
	if firstComma <= 0 {
		return "", false
	}
	rtype := strings.ToUpper(strings.TrimSpace(item[:firstComma]))
	if rtype == "" {
		return "", false
	}
	if isLogicalRuleType(rtype) {
		parts, ok := splitRuleTopLevelCSV(item)
		if !ok || len(parts) < 2 || parts[1] == "" {
			return "", false
		}
		val := strings.TrimSpace(parts[1])
		if !validLogicalExpr(target, rtype, val, 0) {
			return "", false
		}
		return rtype + "," + val + "," + policy, true
	}
	if rtype == "URL-REGEX" || rtype == "URLREGEX" {
		if target == model.TargetMihomo {
			return "", false
		}
		val := strings.TrimSpace(item[firstComma+1:])
		if val == "" {
			return "", false
		}
		return rtype + "," + val + "," + policy, true
	}
	parts := splitCSVFields(item)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	val := strings.TrimSpace(parts[1])
	if !validRuleTypeValue(target, rtype, val, false) {
		return "", false
	}
	rule := rtype + "," + val + "," + policy
	if keepNoResolve && isIPRuleType(rtype) {
		if ruleNoResolve || containsFold(parts[2:], "no-resolve") {
			rule += ",no-resolve"
		}
	}
	return rule, true
}

func (s *ruleExpansionSession) parseMihomoPayload(body []byte, behavior, policy string, ruleNoResolve bool) ([]string, bool) {
	b := strings.ToLower(strings.TrimSpace(behavior))
	items := extractPayloadLines(body)
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		switch b {
		case "domain":
			if strings.ContainsAny(item, " \t,/()[]") {
				return nil, false
			}
			base := domainPayloadRule(item)
			if base == "" {
				return nil, false
			}
			out = append(out, base+","+policy)
		case "ipcidr":
			parts := splitCSVFields(item)
			if len(parts) == 0 || parts[0] == "" {
				return nil, false
			}
			cidr := parts[0]
			pfx, err := netip.ParsePrefix(cidr)
			if err != nil {
				return nil, false
			}
			rtype := "IP-CIDR"
			if pfx.Addr().Is6() {
				rtype = "IP-CIDR6"
			}
			rule := rtype + "," + cidr + "," + policy
			nr := ruleNoResolve || containsFold(parts[1:], "no-resolve")
			if nr {
				rule += ",no-resolve"
			}
			out = append(out, rule)
		default:
			if strings.Contains(item, ",") {
				rule, ok := parseSinglePlainRule(model.TargetMihomo, item, policy, true, ruleNoResolve)
				if !ok {
					return nil, false
				}
				out = append(out, rule)
				continue
			}
			if strings.ContainsAny(item, "() \t/[]") {
				return nil, false
			}
			base := domainPayloadRule(item)
			if base == "" {
				return nil, false
			}
			out = append(out, base+","+policy)
		}
	}
	return out, len(out) > 0
}

func splitRuleTopLevelCSV(line string) ([]string, bool) {
	var fields []string
	var cur strings.Builder
	inQuote := false
	parenDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			switch c {
			case '(':
				parenDepth++
				cur.WriteByte(c)
				continue
			case ')':
				parenDepth--
				if parenDepth < 0 {
					return nil, false
				}
				cur.WriteByte(c)
				continue
			case ',':
				if parenDepth == 0 {
					fields = append(fields, strings.TrimSpace(cur.String()))
					cur.Reset()
					continue
				}
			}
		}
		cur.WriteByte(c)
	}
	if inQuote || parenDepth != 0 {
		return nil, false
	}
	fields = append(fields, strings.TrimSpace(cur.String()))
	return fields, true
}

func convertPlainRuleSetToInline(target model.Target, body []byte, policy string, keepNoResolve, ruleNoResolve bool) ([]string, bool) {
	items := extractPayloadLines(body)
	out := make([]string, 0, len(items))
	for _, item := range items {
		trim := strings.TrimSpace(item)
		if isINISectionHeader(trim) {
			continue
		}
		rule, ok := parseSinglePlainRule(target, trim, policy, keepNoResolve, ruleNoResolve)
		if !ok {
			return nil, false
		}
		out = append(out, rule)
	}
	return out, len(out) > 0
}

func convertQuanXRuleSet(body []byte, policy string) ([]string, bool) {
	items := extractPayloadLines(body)
	out := make([]string, 0, len(items))
	for _, item := range items {
		trim := strings.TrimSpace(item)
		if isINISectionHeader(trim) {
			continue
		}
		firstComma := strings.IndexByte(trim, ',')
		if firstComma <= 0 {
			return nil, false
		}
		rawType := strings.ToLower(strings.TrimSpace(trim[:firstComma]))
		if rawType == "and" || rawType == "or" || rawType == "not" {
			return nil, false
		}
		if rawType == "url-regex" || rawType == "urlregex" {
			val := strings.TrimSpace(trim[firstComma+1:])
			if val == "" {
				return nil, false
			}
			out = append(out, "url-regex, "+val+", "+policy)
			continue
		}
		parts := splitCSVFields(trim)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return nil, false
		}
		val := strings.TrimSpace(parts[1])
		if !validRuleTypeValue(model.TargetQuanX, rawType, val, false) {
			return nil, false
		}
		t := rawType
		switch rawType {
		case "domain":
			t = "host"
		case "domain-suffix":
			t = "host-suffix"
		case "domain-keyword":
			t = "host-keyword"
		case "domain-wildcard":
			t = "host-wildcard"
		case "ip-cidr":
			if strings.Contains(val, ":") {
				t = "ip6-cidr"
			} else {
				t = "ip-cidr"
			}
		case "ip-cidr6", "ip6-cidr":
			t = "ip6-cidr"
		case "geoip":
			t, val = "geoip", strings.ToLower(val)
		case "ip-asn":
			t = "ip-asn"
		case "user-agent":
			t = "user-agent"
		}
		fields := []string{t, val, policy}
		for _, extra := range parts[2:] {
			extra = strings.TrimSpace(extra)
			if extra == "" || strings.EqualFold(extra, "no-resolve") {
				continue
			}
			fields = append(fields, extra)
		}
		out = append(out, strings.Join(fields, ", "))
	}
	return out, len(out) > 0
}

func (s *ruleExpansionSession) expandSurgeStyle(rendered string, keepNoResolve bool) (string, int) {
	lines := normalizeLF(rendered)
	repl := make(map[int][]string)
	section := ""
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if isINISectionHeader(trim) {
			section = strings.ToLower(trim)
			continue
		}
		if section != "[rule]" || isBlankOrComment(trim) {
			continue
		}
		fields := splitCSVFields(ln)
		if len(fields) < 3 || !strings.EqualFold(fields[0], "RULE-SET") {
			continue
		}
		rawURL := fields[1]
		if !isHTTPRuleURL(rawURL) {
			continue
		}
		policy := fields[2]
		ruleNR := containsFold(fields[3:], "no-resolve")
		data, err := s.fetch(rawURL)
		if err != nil {
			s.degraded++
			continue
		}
		t := model.TargetSurge
		if !keepNoResolve {
			t = model.TargetSurfboard
		}
		rules, ok := convertPlainRuleSetToInline(t, data, policy, keepNoResolve, ruleNR)
		if !ok || len(rules) == 0 {
			s.degraded++
			continue
		}
		ind := indentOf(ln)
		expanded := make([]string, 0, len(rules))
		for _, r := range rules {
			expanded = append(expanded, ind+r)
		}
		repl[i] = expanded
	}
	return applyLineReplacements(lines, repl), s.degraded
}

func applyLineReplacements(lines []string, repl map[int][]string) string {
	out := make([]string, 0, len(lines))
	for i, ln := range lines {
		if r, ok := repl[i]; ok {
			out = append(out, r...)
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

type mihomoProviderInfo struct {
	url      string
	behavior string
	format   string
}

func splitYAMLKeyColon(line string) (string, bool) {
	inS, inD := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inD {
				inS = !inS
			}
		case '"':
			if !inS {
				inD = !inD
			}
		case ':':
			if !inS && !inD {
				return strings.TrimSpace(line[:i]), true
			}
		}
	}
	return "", false
}

func yamlSectionBounds(lines []string, headerIdx int) (int, int) {
	end := len(lines)
	for i := headerIdx + 1; i < len(lines); i++ {
		if isTopLevelYAMLLine(lines[i]) {
			end = i
			break
		}
	}
	return headerIdx + 1, end
}

func flowMapEndLine(lines []string, startLine int) int {
	depth := 0
	inD, inS := false, false
	started := false
	for i := startLine; i < len(lines); i++ {
		ln := lines[i]
		for j := 0; j < len(ln); j++ {
			c := ln[j]
			if !started {
				if c == '{' {
					started = true
					depth = 1
				}
				continue
			}
			if inD {
				if c == '\\' {
					j++
					continue
				}
				if c == '"' {
					inD = false
				}
				continue
			}
			if inS {
				if c == '\'' {
					if j+1 < len(ln) && ln[j+1] == '\'' {
						j++
						continue
					}
					inS = false
				}
				continue
			}
			switch c {
			case '"':
				inD = true
			case '\'':
				inS = true
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

func (s *ruleExpansionSession) expandMihomo(rendered string) (string, int) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil || doc == nil {
		return rendered, 0
	}
	rawProviders, _ := doc["rule-providers"].(map[string]any)
	providers := make(map[string]mihomoProviderInfo, len(rawProviders))
	for k, v := range rawProviders {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		info := mihomoProviderInfo{}
		info.url, _ = m["url"].(string)
		info.behavior, _ = m["behavior"].(string)
		info.format, _ = m["format"].(string)
		providers[k] = info
	}

	lines := normalizeLF(rendered)
	providerStart, ruleStart := -1, -1
	for i, ln := range lines {
		if isTopLevelYAMLLine(ln) && strings.Contains(ln, ":") {
			trim := strings.TrimSpace(ln)
			if strings.HasPrefix(trim, "rule-providers:") {
				providerStart = i
			} else if strings.HasPrefix(trim, "rules:") {
				ruleStart = i
			}
		}
	}

	removeProvider := make(map[string]bool)
	failedProvider := make(map[string]bool)
	repl := make(map[int][]string)

	if ruleStart >= 0 {
		rs, re := yamlSectionBounds(lines, ruleStart)
		for i := rs; i < re; i++ {
			trim := strings.TrimSpace(lines[i])
			if isBlankOrComment(trim) || !strings.HasPrefix(trim, "-") {
				continue
			}
			rawItem := strings.TrimSpace(trim[1:])
			var ruleText string
			if err := yaml.Unmarshal([]byte(rawItem), &ruleText); err != nil || ruleText == "" {
				ruleText = unquoteScalarToken(rawItem)
			}
			parts := splitCSVFields(ruleText)
			if len(parts) < 3 || !strings.EqualFold(parts[0], "RULE-SET") {
				continue
			}
			provName := strings.TrimSpace(parts[1])
			prov, ok := providers[provName]
			if !ok || prov.url == "" || !isHTTPRuleURL(prov.url) {
				continue
			}
			policy := parts[2]
			ruleNR := containsFold(parts[3:], "no-resolve")
			if strings.EqualFold(prov.format, "mrs") {
				s.degraded++
				failedProvider[provName] = true
				continue
			}
			data, err := s.fetch(prov.url)
			if err != nil {
				s.degraded++
				failedProvider[provName] = true
				continue
			}
			rules, ok := s.parseMihomoPayload(data, prov.behavior, policy, ruleNR)
			if !ok || len(rules) == 0 {
				s.degraded++
				failedProvider[provName] = true
				continue
			}
			ind := indentOf(lines[i])
			expanded := make([]string, 0, len(rules))
			for _, r := range rules {
				expanded = append(expanded, ind+"- "+yamlScalarText(r))
			}
			repl[i] = expanded
			removeProvider[provName] = true
		}
	}

	for p := range removeProvider {
		if failedProvider[p] {
			delete(removeProvider, p)
		}
	}

	if providerStart >= 0 && len(removeProvider) > 0 && len(providers) > 0 {
		rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[providerStart]), "rule-providers:"))
		if rest != "" && !strings.HasPrefix(rest, "#") {
			kept := make(map[string]any, len(providers)-len(removeProvider))
			for k, v := range rawProviders {
				if !removeProvider[k] {
					kept[k] = v
				}
			}
			endLine := flowMapEndLine(lines, providerStart)
			if data, err := yaml.Marshal(map[string]any{"rule-providers": kept}); err == nil && endLine >= providerStart {
				repl[providerStart] = strings.Split(strings.TrimRight(string(data), "\n"), "\n")
				for j := providerStart + 1; j <= endLine; j++ {
					repl[j] = nil
				}
			}
		} else {
			ps, pe := yamlSectionBounds(lines, providerStart)
			baseIndent := -1
			for i := ps; i < pe; i++ {
				if strings.TrimSpace(lines[i]) == "" {
					continue
				}
				ind := len(indentOf(lines[i]))
				if baseIndent < 0 || ind < baseIndent {
					baseIndent = ind
				}
			}
			if baseIndent > 0 {
				entryLines := make(map[string][]int)
				curName := ""
				var curIdx []int
				saveEntry := func() {
					if curName != "" {
						entryLines[curName] = append(entryLines[curName], curIdx...)
					}
					curName, curIdx = "", nil
				}
				for i := ps; i < pe; i++ {
					trim := strings.TrimSpace(lines[i])
					ind := len(indentOf(lines[i]))
					if trim != "" && ind == baseIndent {
						if keyRaw, ok := splitYAMLKeyColon(lines[i]); ok {
							saveEntry()
							curName = unquoteScalarToken(keyRaw)
							curIdx = []int{i}
							continue
						}
					}
					if curName != "" {
						curIdx = append(curIdx, i)
					}
				}
				saveEntry()
				for name := range removeProvider {
					for _, idx := range entryLines[name] {
						if _, isRuleRepl := repl[idx]; !isRuleRepl {
							repl[idx] = nil
						}
					}
				}
			}
			hasRemaining := false
			for i := ps; i < pe; i++ {
				trim := strings.TrimSpace(lines[i])
				if trim == "" || strings.HasPrefix(trim, "#") {
					continue
				}
				if r, ok := repl[i]; ok && len(r) == 0 {
					continue
				}
				hasRemaining = true
				break
			}
			if !hasRemaining {
				repl[providerStart] = nil
			}
		}
	}

	return applyLineReplacements(lines, repl), s.degraded
}

func iniParamValue(fields []string, keys ...string) string {
	for _, want := range keys {
		for _, f := range fields {
			eq := strings.IndexByte(f, '=')
			if eq <= 0 {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(f[:eq]), want) {
				return unquoteScalarToken(strings.TrimSpace(f[eq+1:]))
			}
		}
	}
	return ""
}

func (s *ruleExpansionSession) expandLoon(rendered string) (string, int) {
	lines := normalizeLF(rendered)
	ruleHeaderIdx := -1
	for i, ln := range lines {
		if strings.EqualFold(strings.TrimSpace(ln), "[Rule]") {
			ruleHeaderIdx = i
			break
		}
	}
	if ruleHeaderIdx < 0 {
		return rendered, 0
	}

	repl := make(map[int][]string)
	insertTop := make([]string, 0)
	section := ""
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if isINISectionHeader(trim) {
			section = strings.ToLower(trim)
			continue
		}
		if section != "[remote rule]" || isBlankOrComment(trim) {
			continue
		}
		fields := splitCSVFields(ln)
		if len(fields) == 0 {
			continue
		}
		rawURL := fields[0]
		if !isHTTPRuleURL(rawURL) {
			continue
		}
		policy := iniParamValue(fields[1:], "policy")
		if policy == "" {
			s.degraded++
			continue
		}
		data, err := s.fetch(rawURL)
		if err != nil {
			s.degraded++
			continue
		}
		rules, ok := convertPlainRuleSetToInline(model.TargetLoon, data, policy, true, false)
		if !ok || len(rules) == 0 {
			s.degraded++
			continue
		}
		ind := indentOf(ln)
		expanded := make([]string, 0, len(rules))
		for _, r := range rules {
			expanded = append(expanded, ind+r)
		}
		repl[i] = nil
		insertTop = append(insertTop, expanded...)
	}
	if len(insertTop) > 0 {
		head := make([]string, 0, len(insertTop)+1)
		head = append(head, lines[ruleHeaderIdx])
		head = append(head, insertTop...)
		repl[ruleHeaderIdx] = head
	}
	return applyLineReplacements(lines, repl), s.degraded
}

func (s *ruleExpansionSession) expandQuanX(rendered string) (string, int) {
	lines := normalizeLF(rendered)
	localHeaderIdx := -1
	for i, ln := range lines {
		if strings.EqualFold(strings.TrimSpace(ln), "[filter_local]") {
			localHeaderIdx = i
			break
		}
	}
	if localHeaderIdx < 0 {
		return rendered, 0
	}

	repl := make(map[int][]string)
	insertTop := make([]string, 0)
	section := ""
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if isINISectionHeader(trim) {
			section = strings.ToLower(trim)
			continue
		}
		if section != "[filter_remote]" || isBlankOrComment(trim) {
			continue
		}
		fields := splitCSVFields(ln)
		if len(fields) == 0 {
			continue
		}
		rawURL := fields[0]
		if !isHTTPRuleURL(rawURL) {
			continue
		}
		policy := iniParamValue(fields[1:], "force-policy", "policy")
		if policy == "" {
			s.degraded++
			continue
		}
		data, err := s.fetch(rawURL)
		if err != nil {
			s.degraded++
			continue
		}
		rules, ok := convertQuanXRuleSet(data, policy)
		if !ok || len(rules) == 0 {
			s.degraded++
			continue
		}
		ind := indentOf(ln)
		expanded := make([]string, 0, len(rules))
		for _, r := range rules {
			expanded = append(expanded, ind+r)
		}
		repl[i] = nil
		insertTop = append(insertTop, expanded...)
	}
	if len(insertTop) > 0 {
		head := make([]string, 0, len(insertTop)+1)
		head = append(head, lines[localHeaderIdx])
		head = append(head, insertTop...)
		repl[localHeaderIdx] = head
	}
	return applyLineReplacements(lines, repl), s.degraded
}
