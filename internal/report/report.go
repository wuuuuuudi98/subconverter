package report

import "maps"

type Report struct {
	ExportedNodes    int            `json:"exported_nodes"`
	SkippedNodes     int            `json:"skipped_nodes"`
	DegradedParams   int            `json:"degraded_params"`
	SkippedByReason  map[string]int `json:"skipped_by_reason,omitempty"`
	DegradedByReason map[string]int `json:"degraded_by_reason,omitempty"`
}

func New() Report { return Report{} }

func (r *Report) AddExported() { r.ExportedNodes++ }

func (r *Report) AddSkip(reason string) {
	if r.SkippedByReason == nil {
		r.SkippedByReason = make(map[string]int, 4)
	}
	r.SkippedNodes++
	r.SkippedByReason[reason]++
}

func (r *Report) AddDegrade(reason string) {
	if r.DegradedByReason == nil {
		r.DegradedByReason = make(map[string]int, 4)
	}
	r.DegradedParams++
	r.DegradedByReason[reason]++
}

func (r *Report) Merge(other Report) {
	r.ExportedNodes += other.ExportedNodes
	r.SkippedNodes += other.SkippedNodes
	r.DegradedParams += other.DegradedParams
	mergeCounts(&r.SkippedByReason, other.SkippedByReason)
	mergeCounts(&r.DegradedByReason, other.DegradedByReason)
}

func mergeCounts(dst *map[string]int, src map[string]int) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[string]int, len(src))
	}
	for k, v := range src {
		(*dst)[k] += v
	}
}

func (r Report) Clone() Report {
	return Report{
		ExportedNodes:    r.ExportedNodes,
		SkippedNodes:     r.SkippedNodes,
		DegradedParams:   r.DegradedParams,
		SkippedByReason:  maps.Clone(r.SkippedByReason),
		DegradedByReason: maps.Clone(r.DegradedByReason),
	}
}
