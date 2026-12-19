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
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

// ── Stub pages ────────────────────────────────────────────────────────────────

type stubPageData struct {
	Title           string
	ActivePage      string
	DashHref        string
	WrHref          string
	CostsHref       string
	InfraHref       string
	NsHref          string
	OptHref         string
	WasteHref       string
	SecurityHref    string
	IncidentsHref   string
	ClusterName     string
	CriticalCount   int
	Clusters        []sidebarCluster
	DiagnosticsHref string
	SettingsHref    string
	AIConfigured    bool
	AIProvider      string
	AIModel         string
}

var getStubTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(
		template.New("stub.html").
			ParseFS(templateFS, "templates/base.html", "templates/sidebar.html", "templates/stub.html"),
	)
})

func (srv *server) handleStubPage(page, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := srv.activeCtx(r)
		state := srv.getState(ctx)
		state.mu.RLock()
		scan := state.scan
		state.mu.RUnlock()

		q := "?cluster=" + url.QueryEscape(ctx)
		data := stubPageData{
			Title:           title,
			ActivePage:      page,
			DashHref:        "/" + q,
			WrHref:          "/warroom" + q,
			CostsHref:       "/costs" + q,
			InfraHref:       "/infrastructure" + q,
			NsHref:          "/namespaces" + q,
			OptHref:         "/node-optimization" + q,
			WasteHref:       "/waste" + q,
			SecurityHref:    "/security" + q,
			IncidentsHref:   "/incidents" + q,
			DiagnosticsHref: "/settings/diagnostics" + q,
			SettingsHref:    "/settings" + q,
			ClusterName:     displayName(ctx),
			CriticalCount:   countCriticalIssues(scan),
			Clusters:        convertToSidebarClusters(srv.clusterList, ctx, sidebarBasePath(page)),
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		var buf strings.Builder
		if err := getStubTmpl().Execute(&buf, data); err != nil {
			log.Printf("stub template: %v", err)
			http.Error(w, "template error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(buf.String()))
	}
}

var getSettingsTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(
		template.New("settings.html").
			ParseFS(templateFS, "templates/base.html", "templates/sidebar.html", "templates/settings.html"),
	)
})

func (srv *server) handleSettingsPage(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	q := "?cluster=" + url.QueryEscape(ctx)
	aiConfigured := srv.aiProvider != nil && srv.aiRuntime != nil && srv.aiRuntime.cache != nil
	data := stubPageData{
		Title: "Settings", ActivePage: "settings", DashHref: "/" + q, WrHref: "/warroom" + q,
		AIConfigured: aiConfigured,
		CostsHref:    "/costs" + q, InfraHref: "/infrastructure" + q, NsHref: "/namespaces" + q,
		OptHref: "/node-optimization" + q, WasteHref: "/waste" + q, SecurityHref: "/security" + q,
		IncidentsHref: "/incidents" + q, ClusterName: displayName(ctx), CriticalCount: countCriticalIssues(scan),
		Clusters:        convertToSidebarClusters(srv.clusterList, ctx, "/settings"),
		DiagnosticsHref: "/settings/diagnostics" + q,
		SettingsHref:    "/settings" + q,
	}
	if aiConfigured {
		data.AIProvider = srv.aiRuntime.providerName
		data.AIModel = srv.aiRuntime.model
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	if err := getSettingsTmpl().Execute(w, data); err != nil {
		log.Printf("settings template: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// nsNetPolicySets returns two maps of namespace names: one protected, one unprotected.
func nsNetPolicySets(scan *clusterScan) (protected, unprotected map[string]bool) {
	protected = make(map[string]bool)
	unprotected = make(map[string]bool)
	if scan == nil || scan.netAudit == nil {
		return
	}
	for _, ns := range scan.netAudit.ProtectedNamespaces {
		protected[ns.Name] = true
	}
	for _, ns := range scan.netAudit.UnprotectedNamespaces {
		unprotected[ns.Name] = true
	}
	return
}

// wasteCountByNS counts all waste audit items per namespace.
// Namespace badges count every finding attributed to the namespace, including
// namespace-resource findings, operational findings, and retention findings.
func wasteCountByNS(scan *clusterScan) map[string]int {
	counts := make(map[string]int)
	if scan == nil {
		return counts
	}
	for _, f := range analyzer.BuildWastePresentation(scan.wasteAudit).Findings {
		ns := f.Namespace
		if f.Kind == "Namespace" {
			ns = f.Name
		}
		counts[ns]++
	}
	return counts
}

// ── Retired cost-oriented routes ─────────────────────────────────────────────

// handleOptimizationsPage keeps bookmarks to the retired Optimizations page
// working. Its operational content lives on Resource Hygiene; the monetary
// presentation was removed from the dashboard.
func (srv *server) handleOptimizationsPage(w http.ResponseWriter, r *http.Request) {
	target := "/waste"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// ── Security Posture page ─────────────────────────────────────────────────────

type securityPageData struct {
	DashHref        string
	WrHref          string
	CostsHref       string
	InfraHref       string
	WasteHref       string
	SecurityHref    string
	IncidentsHref   string
	DiagnosticsHref string
	SettingsHref    string
	ActivePage      string
	ClusterName     string
	NsHref          string
	OptHref         string
	CriticalCount   int
	Clusters        []sidebarCluster

	CISScore              int
	CISScoreColor         string
	TotalChecks           int
	PassedChecks          int
	FailedChecks          int
	Controls              []analyzer.CISControl
	Risks                 models.SecurityRisks
	HasRisks              bool
	TotalPods             int
	PriorityActions       []string
	ScannedAtMs           int64
	ScanAvailable         bool
	ExpectedInfra         int
	RequiresReview        int
	Findings              []securityFindingGroup
	PassedControls        []analyzer.CISControl
	TopFindingSummaries   []string
	UnprotectedNS         []analyzer.NamespaceNetworkStatus
	ProtectedNSCount      int
	NetworkNamespaceTotal int
	NetworkAuditWarnings  []analyzer.NetworkAuditWarning
	NetworkAvailable      bool
	ScanCoverage          string
}

type securityFindingResource struct {
	Namespace string
	Resource  string
	Container string
	Evidence  string
	Expected  bool
	Command   string
}

type securityFindingGroup struct {
	Type          string
	Severity      string
	SeverityClass string
	Name          string
	Count         int
	Unit          string
	ScopeCount    int
	Evidence      string
	Action        string
	ExpectedCount int
	Resources     []securityFindingResource
}

type securityFindingMeta struct {
	Name, Unit, Evidence, Action string
}

var securityFindingMetadata = map[string]securityFindingMeta{
	"host_path_volume":        {"HostPath mounts", "mounts", "Pod specs include hostPath volume mounts.", "Review each mount and verify whether the workload requires host access."},
	"privileged_container":    {"Privileged containers", "containers", "Container security contexts set privileged: true.", "Review which containers require privileged access."},
	"host_network":            {"Host network", "pods", "Pod specs set hostNetwork: true.", "Review host-network requirements and reduce usage where appropriate."},
	"host_pid":                {"Host PID", "pods", "Pod specs set hostPID: true.", "Review host-PID requirements."},
	"host_ipc":                {"Host IPC", "pods", "Pod specs set hostIPC: true.", "Review host-IPC requirements."},
	"default_service_account": {"Default ServiceAccount", "pods", "Pod specs use the default ServiceAccount.", "Review required permissions and whether a dedicated ServiceAccount is appropriate."},
	"running_as_root":         {"Non-root enforcement", "containers", "Pod specs do not explicitly enforce non-root execution.", "Review image requirements and enforce non-root execution where appropriate."},
	"missing_resource_limits": {"Resource limits", "containers", "Container specs omit a CPU limit, memory limit, or both.", "Review containers missing CPU or memory limits."},
	"added_capabilities":      {"Added capabilities", "containers", "Container security contexts add Linux capabilities.", "Review each added capability against workload requirements."},
	"privilege_escalation":    {"Privilege escalation", "containers", "Container specs permit or do not explicitly disable privilege escalation.", "Review requirements and disable privilege escalation where appropriate."},
}

func buildSecurityFindingGroups(issues []models.SecurityIssue) []securityFindingGroup {
	byType := make(map[string]*securityFindingGroup)
	scopes := make(map[string]map[string]struct{})
	for _, issue := range issues {
		meta, ok := securityFindingMetadata[issue.Type]
		if !ok {
			continue
		}
		group := byType[issue.Type]
		if group == nil {
			group = &securityFindingGroup{
				Type: issue.Type, Severity: issue.Severity, SeverityClass: securitySeverityClass(issue.Severity),
				Name: meta.Name, Unit: meta.Unit, Evidence: meta.Evidence, Action: meta.Action,
			}
			byType[issue.Type] = group
			scopes[issue.Type] = make(map[string]struct{})
		}
		if securitySeverityRank(issue.Severity) > securitySeverityRank(group.Severity) {
			group.Severity = issue.Severity
			group.SeverityClass = securitySeverityClass(issue.Severity)
		}
		resource, container := issue.Name, ""
		if issue.Resource == "container" {
			if parts := strings.SplitN(issue.Name, "/", 2); len(parts) == 2 {
				resource, container = parts[0], parts[1]
			}
		}
		expected := strings.Contains(issue.Description, "(expected for this infrastructure component)")
		if expected {
			group.ExpectedCount++
		}
		command := ""
		if issue.Namespace != "" && resource != "" {
			command = fmt.Sprintf("kubectl get pod %s -n %s -o yaml", resource, issue.Namespace)
		}
		group.Resources = append(group.Resources, securityFindingResource{
			Namespace: issue.Namespace, Resource: resource, Container: container,
			Evidence: issue.Description, Expected: expected, Command: command,
		})
		group.Count++
		scopes[issue.Type][issue.Namespace+"/"+resource] = struct{}{}
	}
	groups := make([]securityFindingGroup, 0, len(byType))
	for issueType, group := range byType {
		group.ScopeCount = len(scopes[issueType])
		groups = append(groups, *group)
	}
	sort.SliceStable(groups, func(i, j int) bool {
		ri, rj := securitySeverityRank(groups[i].Severity), securitySeverityRank(groups[j].Severity)
		if ri == rj {
			return groups[i].Count > groups[j].Count
		}
		return ri > rj
	})
	return groups
}

func securitySeverityRank(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func securitySeverityClass(severity string) string {
	switch severity {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	default:
		return "info"
	}
}

var getSecurityTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(
		template.New("security.html").
			Funcs(template.FuncMap{
				"add": func(a, b int) int { return a + b },
			}).
			ParseFS(templateFS,
				"templates/base.html",
				"templates/sidebar.html",
				"templates/security.html"),
	)
})

func (srv *server) handleSecurityPage(w http.ResponseWriter, r *http.Request) {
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

	q := "?cluster=" + url.QueryEscape(ctx)

	var clusters []sidebarCluster
	if len(srv.clusterList) > 1 {
		for _, c := range srv.clusterList {
			label := displayName(c)
			clusters = append(clusters, sidebarCluster{
				Href:     "/security?" + url.Values{"cluster": {c}}.Encode(),
				Label:    label,
				IsActive: c == ctx,
			})
		}
	}

	data := securityPageData{
		DashHref:        "/" + q,
		WrHref:          "/warroom" + q,
		CostsHref:       "/costs" + q,
		InfraHref:       "/infrastructure" + q,
		WasteHref:       "/waste" + q,
		SecurityHref:    "/security" + q,
		IncidentsHref:   "/incidents" + q,
		DiagnosticsHref: "/settings/diagnostics" + q,
		SettingsHref:    "/settings" + q,
		ActivePage:      "security",
		NsHref:          "/namespaces" + q,
		OptHref:         "/node-optimization" + q,
		ClusterName:     displayName(ctx),
		CriticalCount:   countCriticalIssues(scan),
		Clusters:        clusters,
		ScannedAtMs:     time.Now().UnixMilli(),
	}

	data.ScanAvailable = scan.secAudit != nil && scan.cisResult != nil
	if data.ScanAvailable {
		data.CISScore = scan.cisResult.Score
		data.TotalChecks = scan.cisResult.TotalChecks
		data.PassedChecks = scan.cisResult.PassedChecks
		data.FailedChecks = scan.cisResult.FailedChecks
		data.Controls = make([]analyzer.CISControl, len(scan.cisResult.Controls))
		copy(data.Controls, scan.cisResult.Controls)
		sort.SliceStable(data.Controls, func(i, j int) bool {
			return !data.Controls[i].Passed && data.Controls[j].Passed
		})
		for _, control := range data.Controls {
			if control.Passed {
				data.PassedControls = append(data.PassedControls, control)
			}
		}
	}
	if data.ScanAvailable {
		data.Risks = scan.secAudit.Risks
		data.TotalPods = scan.secAudit.TotalPodsAudited
		data.PriorityActions = scan.secAudit.PriorityActions
		data.Findings = buildSecurityFindingGroups(scan.secAudit.Issues)
		for i := 0; i < len(data.Findings) && i < 3; i++ {
			finding := data.Findings[i]
			data.TopFindingSummaries = append(data.TopFindingSummaries,
				fmt.Sprintf("%s on %d %s", finding.Name, finding.Count, finding.Unit))
		}
		for _, issue := range scan.secAudit.Issues {
			if strings.Contains(issue.Description, "(expected for this infrastructure component)") {
				data.ExpectedInfra++
			} else {
				data.RequiresReview++
			}
		}
		r := scan.secAudit.Risks
		data.HasRisks = r.RunningAsRoot > 0 || r.PrivilegedContainers > 0 ||
			r.HostNetwork > 0 || r.HostPID > 0 || r.HostIPC > 0 ||
			r.HostPathVolumes > 0 || r.DefaultServiceAccount > 0 ||
			r.MissingResourceLimits > 0 ||
			r.AddedCapabilities > 0 || r.PrivilegeEscalation > 0
	}
	if scan.netAudit != nil {
		data.NetworkAvailable = true
		data.UnprotectedNS = scan.netAudit.UnprotectedNamespaces
		data.ProtectedNSCount = len(scan.netAudit.ProtectedNamespaces)
		data.NetworkNamespaceTotal = scan.netAudit.TotalNamespaces
		data.NetworkAuditWarnings = scan.netAudit.Warnings
		if data.NetworkNamespaceTotal == 0 {
			data.NetworkNamespaceTotal = data.ProtectedNSCount + len(data.UnprotectedNS)
		}
	}
	switch {
	case !data.ScanAvailable:
		data.ScanCoverage = "Unavailable"
	case !data.NetworkAvailable:
		data.ScanCoverage = "Partial"
	case scan.netAudit != nil && len(scan.netAudit.Warnings) > 0:
		// Some namespace(s) couldn't be checked (API error) — the network
		// audit ran, but its result is incomplete, not the full picture.
		data.ScanCoverage = "Partial"
	default:
		data.ScanCoverage = "Complete"
	}

	switch {
	case data.CISScore >= 70:
		data.CISScoreColor = "green"
	case data.CISScore >= 40:
		data.CISScoreColor = "orange"
	default:
		data.CISScoreColor = "red"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	var buf strings.Builder
	if err := getSecurityTmpl().Execute(&buf, data); err != nil {
		log.Printf("security template: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Write([]byte(buf.String()))
}
