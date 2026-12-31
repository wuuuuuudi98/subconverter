package filter

import (
	"regexp"
	"testing"

	"subconverter/internal/model"
)

func node(name string) model.Proxy {
	return model.Proxy{Type: model.ProxySS, Name: name, Server: "1.2.3.4", Port: 8388}
}

func namesOf(nodes []model.Proxy) []string {
	out := make([]string, len(nodes))
	for i, n := range nodes {
		out[i] = n.Name
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestApplyIncludeExclude(t *testing.T) {
	nodes := []model.Proxy{
		node("HK-Pro-1"),
		node("JP-Pro-2"),
		node("HK-Test-3"),
		node("US-Home"),
	}

	cases := []struct {
		name     string
		includes []string
		excludes []string
		want     []string
	}{
		{
			name:     "include only",
			includes: []string{`^HK`},
			want:     []string{"HK-Pro-1", "HK-Test-3"},
		},
		{
			name:     "exclude only",
			excludes: []string{`Test`, `Home`},
			want:     []string{"HK-Pro-1", "JP-Pro-2"},
		},
		{
			name:     "exclude takes precedence over include",
			includes: []string{`^HK`, `Pro`},
			excludes: []string{`Test`},
			want:     []string{"HK-Pro-1", "JP-Pro-2"},
		},
		{
			name:     "include and exclude hit exact same node",
			includes: []string{`Pro`},
			excludes: []string{`Pro`},
			want:     []string{},
		},
		{
			name: "no filters keeps all",
			want: []string{"HK-Pro-1", "JP-Pro-2", "HK-Test-3", "US-Home"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var incs, excs []*regexp.Regexp
			for _, s := range tc.includes {
				incs = append(incs, regexp.MustCompile(s))
			}
			for _, s := range tc.excludes {
				excs = append(excs, regexp.MustCompile(s))
			}
			got := Apply(nodes, incs, excs)
			gotNames := namesOf(got)
			want := tc.want
			if want == nil {
				want = []string{}
			}
			if len(gotNames) == 0 && len(want) == 0 {
				return
			}
			if !equalStrings(gotNames, want) {
				t.Errorf("Apply() names = %v, want %v", gotNames, want)
			}
		})
	}
}

func TestApplyEmptyNameFallbackAndDedup(t *testing.T) {
	cases := []struct {
		name  string
		input []model.Proxy
		want  []string
	}{
		{
			name:  "empty name falls back to type-server:port",
			input: []model.Proxy{{Type: model.ProxyVLESS, Server: "v.example.com", Port: 443}},
			want:  []string{"vless-v.example.com:443"},
		},
		{
			name:  "multiple empty names deduplicated",
			input: []model.Proxy{{Type: model.ProxySS, Server: "1.2.3.4", Port: 8388}, {Type: model.ProxySS, Server: "1.2.3.4", Port: 8388}},
			want:  []string{"ss-1.2.3.4:8388", "ss-1.2.3.4:8388-2"},
		},
		{
			name:  "A A A-2 collision avoids reserved suffix",
			input: []model.Proxy{node("A"), node("A"), node("A-2")},
			want:  []string{"A", "A-3", "A-2"},
		},
		{
			name:  "A A A sequential suffixes",
			input: []model.Proxy{node("A"), node("A"), node("A")},
			want:  []string{"A", "A-2", "A-3"},
		},
		{
			name:  "preexisting A-2 before A A",
			input: []model.Proxy{node("A-2"), node("A"), node("A")},
			want:  []string{"A-2", "A", "A-3"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Apply(tc.input, nil, nil)
			gotNames := namesOf(got)
			if !equalStrings(gotNames, tc.want) {
				t.Errorf("Apply() names = %v, want %v", gotNames, tc.want)
			}
			seen := make(map[string]bool)
			for _, n := range gotNames {
				if seen[n] {
					t.Errorf("duplicate output name %q in %v", n, gotNames)
				}
				seen[n] = true
			}
		})
	}
}

func TestApplyDoesNotMutateInput(t *testing.T) {
	input := []model.Proxy{node("A"), node("A")}
	_ = Apply(input, nil, nil)
	if input[1].Name != "A" {
		t.Errorf("input mutated: second name = %q, want A", input[1].Name)
	}
}
