package main

import (
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func (srv *server) handleNamespacesPage(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)

	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	if scan == nil {
		if err := state.refresh(srv.clusterList); err != nil {
			srv.writeUnavailable(w, r, ctx)
			return
		}
		state.mu.RLock()
		scan = state.scan
		state.mu.RUnlock()
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, renderNamespacesPage(scan, ctx, srv.clusterList))
}

var getNamespacesTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(
		template.New("namespaces.html").
			Funcs(template.FuncMap{"count": formatCount}).
			ParseFS(templateFS, "templates/base.html", "templates/namespaces.html"))
})

func namespaceGovernanceStates(scan *clusterScan) map[string]string {
	states := make(map[string]string)
	if scan == nil || scan.netAudit == nil {
		return states
	}
	for _, ns := range scan.netAudit.ProtectedNamespaces {
		states[ns.Name] = "Protected"
	}
	for _, ns := range scan.netAudit.UnprotectedNamespaces {
		if ns.PolicyCount > 0 {
			states[ns.Name] = "Partial"
		} else {
			states[ns.Name] = "Unprotected"
		}
	}
	return states
}

type namespacesPageData struct {
	ClusterName, LastScan       string
	Sidebar                     template.HTML
	Rows                        []*namespaceOpsRow
	Critical, Degraded, Healthy int
	Attention, Missing          int
}

type namespaceOpsRow struct {
	Name, Health, Policy           string
	PodCount, Restarts, OOM        int
	HasPods                        bool
	Workloads                      []namespaceWorkload
	Findings                       []namespaceFinding
	Posture                        []namespaceFinding
	RoomURL, IncidentsURL, Command string
}

type namespaceWorkload struct {
	Name, Kind string
	Pods       []string
}

type namespaceFinding struct {
	Idle                                      bool
	Title, Pod, Label, Severity, URL, Message string
}

func (r *namespaceOpsRow) Count() int { return len(r.Findings) + len(r.Posture) }

func renderNamespacesPage(scan *clusterScan, activeCtx string, clusterList []string) string {
	data := namespacesPageData{ClusterName: displayName(activeCtx)}
	if scan != nil && scan.report != nil {
		if scan.report.ClusterName != "" {
			data.ClusterName = scan.report.ClusterName
		}
		if t := scan.report.Timestamp; !t.IsZero() {
			data.LastScan = t.UTC().Format("Jan 02 15:04:05 UTC")
		}
	}
	data.Rows = buildNamespaceOpsRows(scan, activeCtx)
	for _, r := range data.Rows {
		switch r.Health {
		case "Critical":
			data.Critical++
		case "Degraded":
			data.Degraded++
		default:
			data.Healthy++
		}
		if r.Policy == "Unprotected" {
			data.Missing++
		}
	}
	data.Attention = data.Critical + data.Degraded
	data.Sidebar = template.HTML(buildSidebar("namespaces", activeCtx, data.ClusterName,
		clusterList, countCriticalIssues(scan)))
	var buf strings.Builder
	if err := getNamespacesTmpl().Execute(&buf, data); err != nil {
		log.Printf("namespaces template: %v", err)
		return ""
	}
	return buf.String()
}

// Inventory membership comes exclusively from this cluster's namespace snapshot.
func buildNamespaceOpsRows(scan *clusterScan, ctx string) []*namespaceOpsRow {
	if scan == nil || len(scan.namespaces) == 0 {
		return nil
	}
	policy := namespaceGovernanceStates(scan)
	byName := make(map[string]*namespaceOpsRow)
	var rows []*namespaceOpsRow
	for _, ns := range scan.namespaces {
		if ns == nil || ns.Name == "" || byName[ns.Name] != nil {
			continue
		}
		name := ns.Name
		r := &namespaceOpsRow{
			Name: name, Health: "Healthy", Policy: policy[name],
			PodCount: scan.namespacePodCounts[name], HasPods: scan.namespacePodCounts != nil,
			Command: scopedRoomCommand("kubectl get pods -n "+name+" -o wide", ctx),
		}
		byName[name] = r
		rows = append(rows, r)
	}
	addNamespaceWorkloads(scan, byName)
	for _, issue := range collectWarRoomIssues(scan, 0) {
		if r := byName[issue.Namespace]; r != nil && !issue.IsNode {
			r.addFinding(issue, scan, ctx)
		}
	}
	for _, r := range rows {
		r.setLinks(ctx)
	}
	// Health labels already sort in the desired critical, degraded, healthy order.
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Health != b.Health {
			return a.Health < b.Health
		}
		if a.Count() != b.Count() {
			return a.Count() > b.Count()
		}
		return a.Name < b.Name
	})
	return rows
}

func (r *namespaceOpsRow) setLinks(ctx string) {
	q := url.Values{}
	if ctx != "" {
		q.Set("cluster", ctx)
	}
	q.Set("ns", r.Name)
	r.IncidentsURL = "/incidents?" + q.Encode()
	q.Del("ns")
	q.Set("q", r.Name)
	if len(r.Findings) == 0 && len(r.Posture) > 0 {
		q.Set("tab", "namespaces")
	}
	r.RoomURL = "/warroom?" + q.Encode()
}

func (r *namespaceOpsRow) addFinding(issue warRoomIssue, scan *clusterScan, ctx string) {
	if issue.Severity == "critical" {
		r.Health = "Critical"
	} else if r.Health == "Healthy" {
		r.Health = "Degraded"
	}
	r.Restarts += issue.RestartCount
	if store.CanonicalIssueType(issue.Type) == store.IssueOOMKilled {
		r.OOM++
	}
	f := namespaceFinding{
		Idle:  issue.Type == "idle_namespace",
		Title: issue.Resource, Label: issue.Classification, Severity: issue.Severity,
		URL: warRoomIssueURL(issue, ctx), Message: issue.Message,
	}
	if isNamespaceFinding(issue) {
		r.Posture = append(r.Posture, f)
		return
	}
	// Never guess an owner from a pod name. StatefulSet evidence remains per instance.
	if ref, ok := scan.PodWorkloads[r.Name+"/"+issue.Resource]; ok && ref.Kind != "StatefulSet" &&
		ref.Namespace == r.Name && ref.Name != "" {
		f.Title, f.Pod = ref.Name, issue.Resource
	}
	r.Findings = append(r.Findings, f)
}

func addNamespaceWorkloads(scan *clusterScan, rows map[string]*namespaceOpsRow) {
	pods := make(map[models.WorkloadRef][]string)
	for key, ref := range scan.PodWorkloads {
		ns, pod, ok := strings.Cut(key, "/")
		if ok && ns == ref.Namespace && rows[ns] != nil {
			pods[ref] = append(pods[ref], pod)
		}
	}
	for _, ref := range scan.AllWorkloads {
		if r := rows[ref.Namespace]; r != nil {
			sort.Strings(pods[ref])
			r.Workloads = append(r.Workloads, namespaceWorkload{ref.Name, ref.Kind, pods[ref]})
		}
	}
	for _, r := range rows {
		sort.Slice(r.Workloads, func(i, j int) bool {
			a, b := r.Workloads[i], r.Workloads[j]
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Kind < b.Kind
		})
	}
}
