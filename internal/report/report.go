package report

import "maps"

// Report summarizes conversion statistics without exposing sensitive credentials.
type Report struct {
	ExportedNodes    int            `json:"exported_nodes"`
	SkippedNodes     int            `json:"skipped_nodes"`
	DegradedParams   int            `json:"degraded_params"`
	SkippedByReason  map[string]int `json:"skipped_by_reason,omitempty"`
	DegradedByReason map[string]int `json:"degraded_by_reason,omitempty"`
}

// New creates an initialized Report.
func New() Report {
	return Report{
		SkippedByReason:  make(map[string]int),
		DegradedByReason: make(map[string]int),
	}
}

// AddExported increments exported node count.
func (r *Report) AddExported() {
	r.ExportedNodes++
}

// AddSkip records a skipped node under a deterministic reason code.
func (r *Report) AddSkip(reason string) {
	if r.SkippedByReason == nil {
		r.SkippedByReason = make(map[string]int)
	}
	r.SkippedNodes++
	r.SkippedByReason[reason]++
}

// AddDegrade records a degraded or omitted non-critical parameter.
func (r *Report) AddDegrade(reason string) {
	if r.DegradedByReason == nil {
		r.DegradedByReason = make(map[string]int)
	}
	r.DegradedParams++
	r.DegradedByReason[reason]++
}

// Merge merges another Report into r.
func (r *Report) Merge(other Report) {
	r.ExportedNodes += other.ExportedNodes
	r.SkippedNodes += other.SkippedNodes
	r.DegradedParams += other.DegradedParams
	if len(other.SkippedByReason) > 0 {
		if r.SkippedByReason == nil {
			r.SkippedByReason = make(map[string]int)
		}
		for k, v := range other.SkippedByReason {
			r.SkippedByReason[k] += v
		}
	}
	if len(other.DegradedByReason) > 0 {
		if r.DegradedByReason == nil {
			r.DegradedByReason = make(map[string]int)
		}
		for k, v := range other.DegradedByReason {
			r.DegradedByReason[k] += v
		}
	}
}

// Clone returns a deep copy of the report maps.
func (r Report) Clone() Report {
	out := Report{
		ExportedNodes:  r.ExportedNodes,
		SkippedNodes:   r.SkippedNodes,
		DegradedParams: r.DegradedParams,
	}
	if len(r.SkippedByReason) > 0 {
		out.SkippedByReason = maps.Clone(r.SkippedByReason)
	}
	if len(r.DegradedByReason) > 0 {
		out.DegradedByReason = maps.Clone(r.DegradedByReason)
	}
	return out
}
