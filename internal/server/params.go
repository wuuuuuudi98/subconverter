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
	Target      model.Target
	Ver         model.SurgeVer
	URLs        []string
	Includes    []*regexp.Regexp
	Excludes    []*regexp.Regexp
	SkipFailed  bool
	IntervalSec int
	List        bool
	Strict      bool
	Filename    string
	Template    string
}

func parseConvertParams(r *http.Request) (convertParams, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return convertParams{}, errors.New("invalid query string")
	}
	p := convertParams{Ver: model.SurgeVer6, Strict: true, Template: emit.DefaultTemplate}

	if vals, ok := q["target"]; ok {
		raw := ""
		if len(vals) > 0 {
			raw = strings.ToLower(strings.TrimSpace(vals[0]))
		}
		switch raw {
		case "mihomo", "clash", "clashr":
			p.Target = model.TargetMihomo
		case "surge":
			p.Target = model.TargetSurge
		case "mixed", "v2ray", "base64":
			p.Target = model.TargetMixed
		case "auto":
			p.Target = targetFromUA(r.Header.Get("User-Agent"))
		default:
			return convertParams{}, errors.New("invalid target: must be mihomo, clash, surge, mixed, v2ray, base64 or auto")
		}
	} else {
		p.Target = targetFromUA(r.Header.Get("User-Agent"))
	}

	if vals, ok := q["ver"]; ok {
		raw := ""
		if len(vals) > 0 {
			raw = strings.TrimSpace(vals[0])
		}
		switch raw {
		case "5":
			p.Ver = model.SurgeVer5
		case "6":
			p.Ver = model.SurgeVer6
		default:
			return convertParams{}, errors.New("invalid ver: must be 5 or 6")
		}
	} else {
		ua := r.Header.Get("User-Agent")
		if strings.Contains(ua, "Surge/5") {
			p.Ver = model.SurgeVer5
		}
	}

	if r.Method != http.MethodPost {
		for _, rawParam := range q["url"] {
			for _, part := range strings.Split(rawParam, "|") {
				raw := strings.TrimSpace(part)
				if raw == "" {
					return convertParams{}, errors.New("url parameter must not be empty")
				}
				u, err := url.Parse(raw)
				if err != nil || u.Host == "" {
					return convertParams{}, errors.New("invalid url parameter")
				}
				scheme := strings.ToLower(u.Scheme)
				if scheme != "http" && scheme != "https" {
					return convertParams{}, errors.New("url scheme must be http or https")
				}
				p.URLs = append(p.URLs, raw)
			}
		}
		if len(p.URLs) == 0 {
			return convertParams{}, errors.New("missing required url parameter")
		}
		if len(p.URLs) > maxURLsPerRequest {
			return convertParams{}, errors.New("too many url parameters (max 10)")
		}
	}

	for _, raw := range q["include"] {
		re, err := regexp.Compile(raw)
		if err != nil {
			return convertParams{}, errors.New("invalid include regex")
		}
		p.Includes = append(p.Includes, re)
	}
	for _, raw := range q["exclude"] {
		re, err := regexp.Compile(raw)
		if err != nil {
			return convertParams{}, errors.New("invalid exclude regex")
		}
		p.Excludes = append(p.Excludes, re)
	}

	var boolErr error
	if p.SkipFailed, boolErr = parseBoolQuery(q, "skip_failed", false); boolErr != nil {
		return convertParams{}, boolErr
	}

	if r.Method != http.MethodPost {
		if vals, ok := q["interval"]; ok {
			raw := ""
			if len(vals) > 0 {
				raw = strings.TrimSpace(vals[0])
			}
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 || n > maxIntervalSec {
				return convertParams{}, errors.New("invalid interval: must be an integer between 0 and 31536000")
			}
			p.IntervalSec = n
		}
	}

	if p.List, boolErr = parseBoolQuery(q, "list", false); boolErr != nil {
		return convertParams{}, boolErr
	}
	if p.Strict, boolErr = parseBoolQuery(q, "strict", true); boolErr != nil {
		return convertParams{}, boolErr
	}

	if vals, ok := q["filename"]; ok && len(vals) > 0 {
		p.Filename = sanitizeFilename(vals[0])
	}

	if vals, ok := q["template"]; ok {
		raw := ""
		if len(vals) > 0 {
			raw = vals[0]
		}
		tmpl, valid := emit.NormalizeTemplate(raw)
		if !valid {
			return convertParams{}, errors.New("invalid template: must be balanced, region, whitelist or minimal")
		}
		p.Template = tmpl
	}

	return p, nil
}

func parseBoolQuery(q url.Values, key string, def bool) (bool, error) {
	vals, ok := q[key]
	if !ok {
		return def, nil
	}
	raw := ""
	if len(vals) > 0 {
		raw = strings.TrimSpace(vals[0])
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return false, errors.New("invalid " + key + " value")
	}
	return b, nil
}

func sanitizeFilename(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '/' || r == '\\' || r == '"' || r == '\'' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}

func targetFromUA(ua string) model.Target {
	lower := strings.ToLower(ua)
	if strings.Contains(ua, "Surge") || strings.Contains(lower, "surge") {
		return model.TargetSurge
	}
	if strings.Contains(lower, "clash") || strings.Contains(lower, "mihomo") || strings.Contains(lower, "meta") || strings.Contains(lower, "stash") {
		return model.TargetMihomo
	}
	if strings.Contains(lower, "shadowrocket") || strings.Contains(lower, "v2ray") || strings.Contains(lower, "quantumult") || strings.Contains(lower, "nekobox") {
		return model.TargetMixed
	}
	return model.TargetMihomo
}
