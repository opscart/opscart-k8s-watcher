package main

import (
	"html/template"
	"net/http"
	"strconv"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

type capacityPlacement struct {
	Namespace, Pod, Source, Destination string
	Moved                               bool
}
type capacityPlacements struct{ Rows []capacityPlacement }

var capacityPlacementsTmpl = template.Must(template.New("placements").Parse(`<label><input type="checkbox"> Show moved only</label><div class="capacity-scroll"><table aria-label="Modeled Pod placements"><thead><tr><th>Namespace</th><th>Pod</th><th>Current node</th><th>Simulated destination</th><th>Placement</th></tr></thead><tbody>{{range .Rows}}<tr data-moved="{{.Moved}}"><td>{{.Namespace}}</td><td>{{.Pod}}</td><td>{{.Source}}</td><td>{{.Destination}}</td><td>{{if .Moved}}Changed{{else}}Unchanged{{end}}</td></tr>{{end}}</tbody></table></div>`))

// The fragment reads only the selected cluster's already published result.
func (srv *server) handleCapacityPlacements(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	rec := capacityRecommendation(scan, ctx, r.URL.Query().Get("pool_id"))
	if capacityGenerationRejected(w, r, rec) {
		return
	}
	if rec == nil || rec.Classification != analyzer.NodeOptimizationClassificationFeasible || len(rec.Assignments) == 0 {
		http.NotFound(w, r)
		return
	}
	data := capacityPlacements{Rows: make([]capacityPlacement, 0, len(rec.Assignments))}
	for _, a := range rec.Assignments {
		data.Rows = append(data.Rows, capacityPlacement{Namespace: a.Namespace, Pod: a.PodName, Source: a.SourceNode, Destination: a.DestinationNode, Moved: a.SourceNode != a.DestinationNode})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = capacityPlacementsTmpl.Execute(w, data)
}

// capacityGenerationRejected refuses a lazy fragment unless it names the
// snapshot generation of the page that linked it: a missing or malformed
// generation is a bad request, and a generation that is no longer published
// is a conflict. This keeps the summary and the evidence expanded beneath it
// from ever coming from different simulations.
func capacityGenerationRejected(w http.ResponseWriter, r *http.Request, rec *analyzer.NodeOptimizationRecommendation) bool {
	want, err := strconv.ParseUint(r.URL.Query().Get("generation"), 10, 64)
	if err != nil {
		http.Error(w, "A valid generation is required.", http.StatusBadRequest)
		return true
	}
	if rec != nil && want != rec.Model.Snapshot.Generation {
		http.Error(w, "The simulation was updated. Reload the page to see the current result.", http.StatusConflict)
		return true
	}
	return false
}

func capacityRecommendation(scan *clusterScan, ctx, id string) *analyzer.NodeOptimizationRecommendation {
	if id == "" || scan == nil {
		return nil
	}
	var rec *analyzer.NodeOptimizationRecommendation
	for i := range scan.nodeOptimization {
		candidate := &scan.nodeOptimization[i]
		if candidate.PoolID == id && (candidate.Model.Snapshot.ClusterID == "" || candidate.Model.Snapshot.ClusterID == ctx) {
			rec = candidate
			break
		}
	}
	return rec
}
