package main

import (
	"html/template"
	"net/http"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

type capacityPlacement struct {
	Namespace, Pod, Source, Destination string
	Moved                               bool
}
type capacityPlacements struct{ Rows []capacityPlacement }

var capacityPlacementsTmpl = template.Must(template.New("placements").Parse(`<label><input type="checkbox"> Show moved only</label><div class="capacity-scroll"><table aria-label="Modeled Pod placements"><thead><tr><th>Namespace</th><th>Pod</th><th>Current node</th><th>Simulated destination</th><th>CPU request</th><th>Memory request</th><th>Placement</th></tr></thead><tbody>{{range .Rows}}<tr data-moved="{{.Moved}}"><td>{{.Namespace}}</td><td>{{.Pod}}</td><td>{{.Source}}</td><td>{{.Destination}}</td><td>Unavailable</td><td>Unavailable</td><td>{{if .Moved}}Changed{{else}}Unchanged{{end}}</td></tr>{{end}}</tbody></table></div>`))

// The fragment reads only the selected cluster's already published result.
func (srv *server) handleCapacityPlacements(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	rec := capacityRecommendation(scan, ctx, r.URL.Query().Get("pool_id"))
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
