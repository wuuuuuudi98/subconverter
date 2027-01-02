package server

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"subconverter/internal/emit"
	"subconverter/internal/filter"
	"subconverter/internal/model"
)

const (
	maxURLsPerRequest = 10
	maxIntervalSec    = 365 * 86400
	maxRenamesPerReq  = 50
	maxFiltersPerReq  = 50
)

type convertParams struct {
	Target                   model.Target
	Ver                      model.SurgeVer
	URLs                     []string
	Includes, Excludes       []*regexp.Regexp
	Renames                  []filter.RenameRule
	Chains                   []filter.ChainRule
	Emoji, SCV, UDP, TFO     *bool
	FDN                      *bool
	AppendType, Sort, Expand bool
	SkipFailed, List, Strict bool
	DetectConfig             bool
	DroppedJSONRules         int
	DropTargetDNS            bool
	IntervalSec              int
	Filename, Template       string
	ResolvedTemplate         emit.ResolvedTemplate
	Modules                  emit.TemplateModules
}

func (p convertParams) transformOptions() filter.TransformOptions {
	return filter.TransformOptions{
		Includes:   p.Includes,
		Excludes:   p.Excludes,
		Renames:    p.Renames,
		Emoji:      p.Emoji,
		AppendType: p.AppendType,
		Sort:       p.Sort,
		SCV:        p.SCV,
		UDP:        p.UDP,
		TFO:        p.TFO,
		Chains:     p.Chains,
	}
}

var defaultConvertParams = convertParams{
	Target: model.TargetMihomo, Ver: model.SurgeVer6, Strict: true, Template: emit.DefaultTemplate,
}

func parseConvertParams(r *http.Request) (convertParams, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return convertParams{}, errors.New("invalid query string")
	}
	ua := r.Header.Get("User-Agent")
	p := defaultConvertParams
	p.Target = targetFromUA(ua)
	first := func(k string) string { return strings.TrimSpace(q.Get(k)) }

	if q.Has("target") {
		switch strings.ToLower(first("target")) {
		case "mihomo", "clash", "clashr", "clash-verge", "flclash", "clash-party", "stash":
			p.Target = model.TargetMihomo
		case "surge":
			p.Target = model.TargetSurge
		case "loon":
			p.Target = model.TargetLoon
		case "quanx", "qx", "quantumult-x":
			p.Target = model.TargetQuanX
		case "shadowrocket", "sr":
			p.Target = model.TargetShadowrocket
		case "singbox", "sing-box", "hiddify":
			p.Target = model.TargetSingBox
		case "surfboard":
			p.Target = model.TargetSurfboard
		case "mixed", "v2ray", "base64":
			p.Target = model.TargetMixed
		case "auto":
		default:
			return convertParams{}, errors.New("invalid target: must be mihomo, singbox, surge, loon, quanx, shadowrocket, surfboard, mixed or auto")
		}
	}
	if q.Has("ver") {
		switch first("ver") {
		case "5":
			p.Ver = model.SurgeVer5
		case "6":
		default:
			return convertParams{}, errors.New("invalid ver: must be 5 or 6")
		}
	} else if strings.Contains(ua, "Surge/5") {
		p.Ver = model.SurgeVer5
	}
	if r.Method != http.MethodPost {
		if err := fillURLs(q["url"], &p); err != nil {
			return convertParams{}, err
		}
		if q.Has("interval") {
			n, err := strconv.Atoi(first("interval"))
			if err != nil || n < 0 || n > maxIntervalSec {
				return convertParams{}, errors.New("invalid interval: must be an integer between 0 and 31536000")
			}
			p.IntervalSec = n
		}
	}
	if err := parseRegexAndBool(q, &p); err != nil {
		return convertParams{}, err
	}
	p.Filename = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || strings.ContainsRune(`/\"'`, r) {
			return -1
		}
		return r
	}, first("filename"))
	if p.Target == model.TargetMixed || p.Target == model.TargetShadowrocket {
		if q.Has("template") {
			tmpl, ok := emit.NormalizeTemplate(first("template"))
			if !ok {
				return convertParams{}, errors.New("invalid template for selected target")
			}
			p.Template = tmpl
		} else {
			p.Template = emit.DefaultTemplateName()
		}
	} else {
		rawTmpl := ""
		if q.Has("template") {
			rawTmpl = first("template")
		}
		rt, ok := emit.ResolveTemplateFor(string(p.Target), rawTmpl)
		if !ok {
			return convertParams{}, errors.New("invalid template for selected target")
		}
		p.Template = rt.Name()
		p.ResolvedTemplate = rt
	}
	return p, nil
}
func fillURLs(rawParams []string, p *convertParams) error {
	for _, rawParam := range rawParams {
		for _, part := range strings.Split(rawParam, "|") {
			raw := strings.TrimSpace(part)
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" {
				return errors.New("invalid or empty url parameter")
			}
			if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
				return errors.New("url scheme must be http or https")
			}
			p.URLs = append(p.URLs, raw)
		}
	}
	if len(p.URLs) == 0 {
		return errors.New("missing required url parameter")
	}
	if len(p.URLs) > maxURLsPerRequest {
		return errors.New("too many url parameters (max 10)")
	}
	return nil
}
func parseRegexAndBool(q url.Values, p *convertParams) error {
	for _, pair := range []struct {
		key string
		dst *[]*regexp.Regexp
	}{{"include", &p.Includes}, {"exclude", &p.Excludes}} {
		for _, raw := range q[pair.key] {
			if len(*pair.dst) >= maxFiltersPerReq {
				return errors.New("too many " + pair.key + " rules (max 50)")
			}
			re, err := regexp.Compile(raw)
			if err != nil {
				return errors.New("invalid " + pair.key + " regex")
			}
			*pair.dst = append(*pair.dst, re)
		}
	}
	for _, rawParam := range q["rename"] {
		for _, part := range strings.Split(rawParam, "`") {
			if part == "" {
				continue
			}
			if len(p.Renames) >= maxRenamesPerReq {
				return errors.New("too many rename rules (max 50)")
			}
			rr, err := filter.ParseRenameSpec(part)
			if err != nil {
				return errors.New("invalid rename rule: " + err.Error())
			}
			p.Renames = append(p.Renames, rr)
		}
	}
	for _, b := range []struct {
		key string
		dst *bool
	}{
		{"skip_failed", &p.SkipFailed}, {"list", &p.List}, {"strict", &p.Strict},
		{"append_type", &p.AppendType}, {"sort", &p.Sort}, {"expand", &p.Expand},
	} {
		if q.Has(b.key) {
			v, err := strconv.ParseBool(strings.TrimSpace(q.Get(b.key)))
			if err != nil {
				return errors.New("invalid " + b.key + " value")
			}
			*b.dst = v
		}
	}
	for _, bp := range []struct {
		key string
		dst **bool
	}{
		{"emoji", &p.Emoji}, {"scv", &p.SCV}, {"udp", &p.UDP}, {"tfo", &p.TFO}, {"fdn", &p.FDN},
	} {
		if q.Has(bp.key) {
			v, err := strconv.ParseBool(strings.TrimSpace(q.Get(bp.key)))
			if err != nil {
				return errors.New("invalid " + bp.key + " value")
			}
			*bp.dst = &v
		}
	}
	return nil
}
func targetFromUA(ua string) model.Target {
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "quantumult%20x") || strings.Contains(lower, "quantumult x"):
		return model.TargetQuanX
	case strings.Contains(lower, "loon") || strings.Contains(lower, "decar"):
		return model.TargetLoon
	case strings.Contains(lower, "surfboard"):
		return model.TargetSurfboard
	case strings.Contains(lower, "shadowrocket"):
		return model.TargetShadowrocket
	case strings.Contains(lower, "hiddify") || strings.Contains(lower, "sing-box") || strings.Contains(lower, "singbox"):
		return model.TargetSingBox
	case strings.Contains(lower, "stash") || strings.Contains(lower, "clash") || strings.Contains(lower, "mihomo") || strings.Contains(lower, "flclash") || strings.Contains(lower, "meta"):
		return model.TargetMihomo
	case strings.Contains(lower, "surge"):
		return model.TargetSurge
	case strings.Contains(lower, "v2ray") || strings.Contains(lower, "quantumult") || strings.Contains(lower, "nekobox"):
		return model.TargetMixed
	default:
		return model.TargetMihomo
	}
}
