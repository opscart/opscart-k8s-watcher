package main

import (
	"html/template"
	"net/http"
)

var capacityCandidatesTmpl = template.Must(template.New("candidates").Parse(`<div class="capacity-scroll"><table aria-label="Candidate outcomes"><thead><tr><th>Candidate</th><th>Result</th><th>Explanation</th></tr></thead><tbody>{{range .}}<tr><td>{{.Node}}</td><td><span class="capacity-badge capacity-{{.Tone}}">{{.Label}}</span></td><td>{{.Explanation}}</td></tr>{{end}}</tbody></table></div>`))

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
	rows := make([]capacityCandidate, 0, len(rec.CandidateOutcomes))
	for _, c := range rec.CandidateOutcomes {
		label, tone := capacityClassification(c.Classification)
		rows = append(rows, capacityCandidate{Node: c.Node, Label: label, Tone: tone, Explanation: capacityCandidateReason(c)})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = capacityCandidatesTmpl.Execute(w, rows)
}
