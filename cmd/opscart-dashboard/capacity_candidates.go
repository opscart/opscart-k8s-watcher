package main

import (
	"bytes"
	"html/template"
	"net/http"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

// capacityCandidateRows is the lazily loaded candidate table. Resource is
// set only for a pool with a resource-only capacity observation; its columns
// are labeled as such and never describe a placement.
type capacityCandidateRows struct {
	Rows     []capacityCandidate
	Resource bool
}

var capacityCandidatesTmpl = template.Must(template.New("candidates").Parse(`<div class="capacity-scroll"><table class="capacity-stack" aria-label="Candidate outcomes"><thead><tr><th scope="col">Candidate</th><th scope="col">Result</th><th scope="col">Explanation</th>{{if .Resource}}<th scope="col">CPU left (resource-only)</th><th scope="col">Memory left (resource-only)</th><th scope="col">Pod slots left (resource-only)</th>{{end}}</tr></thead><tbody>{{range .Rows}}<tr><td data-label="Candidate">{{.Node}}</td><td data-label="Result"><span class="capacity-badge capacity-{{.Tone}}">{{.Label}}</span></td><td data-label="Explanation">{{.Explanation}}</td>{{if $.Resource}}<td data-label="CPU left (resource-only)">{{.CPU}}</td><td data-label="Memory left (resource-only)">{{.Memory}}</td><td data-label="Pod slots left (resource-only)">{{.Slots}}</td>{{end}}</tr>{{end}}</tbody></table></div>{{if .Resource}}<p class="capacity-note">Resource-only columns subtract every workload request from the usable capacity of the remaining nodes. They do not evaluate scheduling or storage constraints.</p>{{end}}`))

// handleCapacityCandidates serves the candidate table on its own, for
// direct links; the page renders it inline from its own snapshot.
func (srv *server) handleCapacityCandidates(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	rec := capacityRecommendation(scan, ctx, r.URL.Query().Get("pool_id"))
	if capacityGenerationRejected(w, r, rec) {
		return
	}
	if rec == nil || len(rec.CandidateOutcomes) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = capacityCandidatesTmpl.Execute(w, capacityCandidateTable(rec))
}

// capacityCandidateTable lists every candidate outcome of one recommendation,
// with resource-only columns when the pool has a capacity observation.
func capacityCandidateTable(rec *analyzer.NodeOptimizationRecommendation) capacityCandidateRows {
	data := capacityCandidateRows{Rows: make([]capacityCandidate, 0, len(rec.CandidateOutcomes))}
	resource := capacityResourceCandidates(rec.CapacityObservation)
	data.Resource = resource != nil
	for _, c := range rec.CandidateOutcomes {
		label, tone := capacityClassification(c.Classification)
		row := capacityCandidate{Node: c.Node, Label: label, Tone: tone, Explanation: capacityCandidateReason(c)}
		if data.Resource {
			row.CPU, row.Memory, row.Slots = "—", "—", "—"
			if values, ok := resource[c.Node]; ok {
				row.CPU, row.Memory, row.Slots = values[0], values[1], values[2]
			}
		}
		data.Rows = append(data.Rows, row)
	}
	return data
}

// capacityCandidateTableHTML renders the candidate table for the page. A
// pool's candidates are bounded by its node count.
func capacityCandidateTableHTML(rec *analyzer.NodeOptimizationRecommendation) template.HTML {
	if len(rec.CandidateOutcomes) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if err := capacityCandidatesTmpl.Execute(&buf, capacityCandidateTable(rec)); err != nil {
		return ""
	}
	return template.HTML(buf.String())
}

// capacityResourceCandidates formats each candidate's resource-only
// remaining capacity; a metric that is not established shows "—".
func capacityResourceCandidates(observation *analyzer.NodeOptimizationCapacityObservation) map[string][3]string {
	if observation == nil || len(observation.Candidates) == 0 {
		return nil
	}
	result := make(map[string][3]string, len(observation.Candidates))
	for _, candidate := range observation.Candidates {
		values := [3]string{"—", "—", "—"}
		if observation.CPU.Known {
			values[0] = capacityRemainingText("cpu_milli", candidate.RemainingCPUMilli)
		}
		if observation.Memory.Known {
			values[1] = capacityRemainingText("memory_bytes", candidate.RemainingMemoryBytes)
		}
		if observation.PodSlots.Known {
			values[2] = capacityRemainingText("pods", candidate.RemainingPodSlots)
		}
		result[candidate.RemovedNode] = values
	}
	return result
}
