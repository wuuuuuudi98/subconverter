package filter

import (
	"regexp"
	"strconv"

	"subconverter/internal/model"
)

type srcNameKey struct {
	src  int
	name string
}

func Apply(nodes []model.Proxy, includes, excludes []*regexp.Regexp) []model.Proxy {
	if len(nodes) == 0 {
		return nil
	}
	origCount := make(map[srcNameKey]int, len(nodes))
	kept := make([]model.Proxy, 0, len(nodes))
	origBases := make([]string, 0, len(nodes))
	reserved := make(map[string]struct{}, len(nodes))
	hasChain := false

	for _, n := range nodes {
		base := baseName(n)
		origCount[srcNameKey{n.SourceID, base}]++
		if matchesAny(excludes, n.Name) || (len(includes) > 0 && !matchesAny(includes, n.Name)) {
			continue
		}
		if n.UnderlyingProxy != "" {
			hasChain = true
		}
		kept = append(kept, n)
		origBases = append(origBases, base)
		reserved[base] = struct{}{}
	}

	used := make(map[string]struct{}, len(kept))
	nextSuffix := make(map[string]int)
	var keptByOrig map[srcNameKey][]string
	if hasChain {
		keptByOrig = make(map[srcNameKey][]string, len(kept))
	}

	for i := range kept {
		base := origBases[i]
		name := base
		if _, exists := used[name]; exists {
			suffix := nextSuffix[base]
			if suffix < 2 {
				suffix = 2
			}
			for {
				cand := base + "-" + strconv.Itoa(suffix)
				suffix++
				if _, u := used[cand]; !u {
					if _, r := reserved[cand]; !r {
						name = cand
						break
					}
				}
			}
			nextSuffix[base] = suffix
		}
		used[name] = struct{}{}
		kept[i].Name = name
		if hasChain {
			k := srcNameKey{kept[i].SourceID, base}
			keptByOrig[k] = append(keptByOrig[k], name)
		}
	}

	if hasChain {
		for i := range kept {
			up := kept[i].UnderlyingProxy
			if up == "" {
				continue
			}
			k := srcNameKey{kept[i].SourceID, up}
			if origCount[k] == 0 {
				continue
			}
			finals := keptByOrig[k]
			switch len(finals) {
			case 0:
				kept[i].UnderlyingDropped = true
			case 1:
				kept[i].UnderlyingProxy = finals[0]
			default:
				kept[i].UnderlyingAmbiguous = true
			}
		}
	}
	return kept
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
	return string(n.Type) + "-" + n.Server + ":" + strconv.Itoa(n.Port)
}
