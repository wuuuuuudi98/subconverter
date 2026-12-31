package filter

import (
	"fmt"
	"regexp"

	"subconverter/internal/model"
)

func Apply(nodes []model.Proxy, includes, excludes []*regexp.Regexp) []model.Proxy {
	kept := make([]model.Proxy, 0, len(nodes))
	reserved := make(map[string]bool)
	for _, n := range nodes {
		if matchesAny(excludes, n.Name) {
			continue
		}
		if len(includes) > 0 && !matchesAny(includes, n.Name) {
			continue
		}
		kept = append(kept, n)
		reserved[baseName(n)] = true
	}

	out := make([]model.Proxy, 0, len(kept))
	used := make(map[string]bool, len(kept))
	for _, n := range kept {
		base := baseName(n)
		name := base
		if used[name] {
			for suffix := 2; ; suffix++ {
				candidate := fmt.Sprintf("%s-%d", base, suffix)
				if !used[candidate] && !reserved[candidate] {
					name = candidate
					break
				}
			}
		}
		used[name] = true
		n.Name = name
		out = append(out, n)
	}
	return out
}

func matchesAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re != nil && re.MatchString(s) {
			return true
		}
	}
	return false
}

func baseName(n model.Proxy) string {
	if n.Name != "" {
		return n.Name
	}
	return fmt.Sprintf("%s-%s:%d", n.Type, n.Server, n.Port)
}
