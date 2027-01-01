package server

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"subconverter/internal/emit"
	"subconverter/internal/model"
)

const (
	maxURLsPerRequest = 10
	maxIntervalSec    = 365 * 86400
)

type convertParams struct {
	Target                   model.Target
	Ver                      model.SurgeVer
	URLs                     []string
	Includes, Excludes       []*regexp.Regexp
	SkipFailed, List, Strict bool
	IntervalSec              int
	Filename, Template       string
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
		case "mihomo", "clash", "clashr":
			p.Target = model.TargetMihomo
		case "surge":
			p.Target = model.TargetSurge
		case "mixed", "v2ray", "base64":
			p.Target = model.TargetMixed
		case "auto":
		default:
			return convertParams{}, errors.New("invalid target: must be mihomo, clash, surge, mixed, v2ray, base64 or auto")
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
	if q.Has("template") {
		tmpl, ok := emit.NormalizeTemplate(first("template"))
		if !ok {
			return convertParams{}, errors.New("invalid template: must be balanced, region, whitelist or minimal")
		}
		p.Template = tmpl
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
			re, err := regexp.Compile(raw)
			if err != nil {
				return errors.New("invalid " + pair.key + " regex")
			}
			*pair.dst = append(*pair.dst, re)
		}
	}
	for _, b := range []struct {
		key string
		dst *bool
	}{{"skip_failed", &p.SkipFailed}, {"list", &p.List}, {"strict", &p.Strict}} {
		if q.Has(b.key) {
			v, err := strconv.ParseBool(strings.TrimSpace(q.Get(b.key)))
			if err != nil {
				return errors.New("invalid " + b.key + " value")
			}
			*b.dst = v
		}
	}
	return nil
}
func targetFromUA(ua string) model.Target {
	lower := strings.ToLower(ua)
	if strings.Contains(lower, "surge") {
		return model.TargetSurge
	}
	for _, k := range []string{"shadowrocket", "v2ray", "quantumult", "nekobox"} {
		if strings.Contains(lower, k) {
			return model.TargetMixed
		}
	}
	return model.TargetMihomo
}
