package server

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

const maxURLsPerRequest = 10

type convertParams struct {
	Target      model.Target
	Ver         model.SurgeVer
	URLs        []string
	Includes    []*regexp.Regexp
	Excludes    []*regexp.Regexp
	SkipFailed  bool
	IntervalSec int
}

func parseConvertParams(r *http.Request) (convertParams, error) {
	q := r.URL.Query()
	p := convertParams{Ver: model.SurgeVer6}

	if vals, ok := q["target"]; ok {
		raw := ""
		if len(vals) > 0 {
			raw = strings.TrimSpace(vals[0])
		}
		switch raw {
		case "mihomo":
			p.Target = model.TargetMihomo
		case "surge":
			p.Target = model.TargetSurge
		default:
			return convertParams{}, errors.New("invalid target: must be mihomo or surge")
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
		for _, raw := range q["url"] {
			if strings.TrimSpace(raw) == "" {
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

	if vals, ok := q["skip_failed"]; ok {
		raw := ""
		if len(vals) > 0 {
			raw = strings.TrimSpace(vals[0])
		}
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return convertParams{}, errors.New("invalid skip_failed value")
		}
		p.SkipFailed = b
	}

	if r.Method != http.MethodPost {
		if vals, ok := q["interval"]; ok {
			raw := ""
			if len(vals) > 0 {
				raw = strings.TrimSpace(vals[0])
			}
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				return convertParams{}, errors.New("invalid interval: must be a non-negative integer")
			}
			p.IntervalSec = n
		}
	}

	return p, nil
}

func targetFromUA(ua string) model.Target {
	if strings.Contains(ua, "Surge") {
		return model.TargetSurge
	}
	lower := strings.ToLower(ua)
	if strings.Contains(lower, "clash") || strings.Contains(lower, "mihomo") || strings.Contains(lower, "meta") {
		return model.TargetMihomo
	}
	return model.TargetMihomo
}
