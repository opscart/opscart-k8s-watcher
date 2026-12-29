package main

import (
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// investigationAIPageData renders the Investigation page's AI Analysis tab.
// It is built entirely from the cached cluster scan, the incident store, and
// the AI runtime/cache — never from a live Kubernetes read. See
// handleInvestigationAIPage.
type investigationAIPageData struct {
	IncidentEvidenceEnabled bool
	LogExcerptsAllowed      bool
	// LocalLogReads reports that this server reads container logs on
	// request at all; AI log sharing is a separate policy.
	LocalLogReads bool
	investigationSidebarFields
	investigationTabs

	BackURL     string
	ScannedAtMs int64

	Selector string
	Endpoint string
	// EvidencePreviewEndpoint serves the "Evidence to send" preview shown before Investigate.
	EvidencePreviewEndpoint string
	// Previewed is the snapshot carried over from Container Logs (snapshot query
	// parameter), when it is still valid for this cluster and issue. Investigate
	// submits it unchanged.
	Previewed *previewedEvidence

	// CanInvestigateDeeper gates the Investigate-deeper control: shown only
	// for a current GENERATED analysis whose server-resolved focus pod and
	// target container are known, have restarted, are previous-logs
	// eligible, and are not the istio-proxy sidecar — see
	// resolveAILogSignalsTarget (ai_log_signals.go), the single source of
	// truth this and the preview endpoint both call.
	CanInvestigateDeeper      bool
	LogSignalsPreviewEndpoint string
	RefineEndpoint            string
	// AITimeoutMillis is the server's configured shared-refinement provider
	// timeout (srv.aiTimeout, server.go), exposed so the browser's own
	// refinement AbortController timeout can stay slightly longer than the
	// server's actual bound rather than a hardcoded guess.
	AITimeoutMillis int64
	// Refined is true when Result was produced by the refine flow (an
	// operator-approved log_signals evidence item was included) — the
	// template must show the refined-result disclosure instead of the
	// plain generated-result one.
	Refined bool

	// StatusFacts are the header strip, from the latest scan.
	StatusFacts []statusFact

	// Status is one of: NOT_CONFIGURED, NOT_GENERATED, GENERATING, GENERATED, STALE, ERROR.
	// StatusClass is its lowercase, hyphenated CSS-class form.
	Status      string
	StatusClass string
	Message     string
	StaleReason string

	Identity        string
	Namespace       string
	PodName         string
	ContainerName   string
	NodeName        string
	NodePool        string
	IssueType       string
	WorkloadLabel   string
	NamespaceScoped bool
	NodeScoped      bool
	// Severity is the issue's severity in the latest scan, or, when the issue
	// is no longer in it, the severity captured with the cached result
	// (SeverityFromRecord).
	Severity           string
	SeverityFromRecord bool

	// RuntimeProvider and RuntimeModel are the configured provider and model,
	// named before any request is previewed or sent.
	RuntimeProvider string
	RuntimeModel    string

	EvidenceCaptured string
	GeneratedAt      string
	Provider         string
	Model            string
	ConfidenceClass  string
	Result           *aianalysis.AnalysisResponse
	// IncidentResult reports that Result was generated under the incident
	// investigation contract, whose finding and action carry evidence
	// references; otherwise it is a scan assessment.
	IncidentResult bool

	// GenerationEvidence is the exact sanitized evidence a cached result was
	// generated from (GENERATED/STALE) — never rebuilt from the current
	// scan. CurrentEvidence keeps the local operational identifiers.
	// Only the preview and the record of what was sent use external aliases.
	GenerationEvidence []aianalysis.EvidenceItem
	// GenerationSnapshot is the previewed snapshot the result was generated from.
	GenerationSnapshot string
	CurrentEvidence    []aianalysis.EvidenceItem
	// resultGenerated is when the shown result was generated. A preview
	// captured before it is superseded and never offered as the next one.
	resultGenerated time.Time

	CanGenerate bool
	Regenerate  bool
}

// buildInvestigationTabs computes the Evidence/AI tab-bar state for a given
// issue identity. It never captures or hashes evidence — only identity
// enrichment and the opaque selector, via collectWarRoomAISelections, the
// same cheap step the AI issue picker already performed before its removal
// from the War Room page.
func (srv *server) buildInvestigationTabs(cluster string, scan *clusterScan, issueType, namespace, podParam, nodeName, from string) investigationTabs {
	resource, container := podParam, ""
	if idx := strings.Index(podParam, "/"); idx != -1 {
		resource, container = podParam[:idx], podParam[idx+1:]
	}
	issue := warRoomIssue{Type: issueType, Namespace: namespace, Resource: resource, Container: container}
	switch {
	case nodeName != "":
		issue.IsNode = true
		issue.Resource = nodeName
	case isNamespaceFinding(issue):
		issue.Resource = "namespace"
		issue.Container = ""
	}

	configured := srv.aiProvider != nil && srv.aiRuntime != nil && srv.aiRuntime.cache != nil
	tabs := investigationTabs{
		ActiveTab:       "evidence",
		EvidenceTabHref: investigationEvidenceHref(issue, cluster, from),
		AIConfigured:    configured,
	}
	selector := ""
	for _, selection := range collectWarRoomAISelections(scan, cluster, srv.db) {
		candidate := selection.Issue
		// Legacy pod-only links may resolve only when the selection is unique.
		if issue.Container == "" {
			candidate.Container = ""
		}
		if warRoomAIIssueKey(candidate) != warRoomAIIssueKey(issue) {
			continue
		}
		if selector != "" {
			return tabs
		}
		selector = selection.Selector
	}
	if selector != "" {
		tabs.AIAvailable = true
		tabs.AITabHref = investigationAIHref(cluster, selector, from)
		tabs.IssueSelector = selector
	}
	return tabs
}

// investigationEvidenceHref builds the canonical Evidence-tab URL for an
// issue identity — the same shape handleInvestigationPage's Evidence path
// already reads (pod/ns/node/type/cluster/from).
func investigationEvidenceHref(issue warRoomIssue, cluster, from string) string {
	if from == "" {
		from = "warroom"
	}
	values := url.Values{"type": {issue.Type}, "from": {from}}
	if cluster != "" {
		values.Set("cluster", cluster)
	}
	switch {
	case issue.IsNode:
		values.Set("node", issue.Resource)
	case isNamespaceFinding(issue):
		values.Set("ns", issue.Namespace)
	default:
		values.Set("ns", issue.Namespace)
		pod := issue.Resource
		if issue.Container != "" {
			pod += "/" + issue.Container
		}
		values.Set("pod", pod)
	}
	return "/investigate?" + values.Encode()
}

// investigationAIHref builds the AI-tab deep link. Per the routing
// contract, it carries only the cluster, tab=ai, the opaque issue selector,
// and an optional navigation origin — never namespace/pod/container/node.
func investigationAIHref(cluster, selector, from string) string {
	values := url.Values{"tab": {"ai"}, "issue": {selector}}
	if cluster != "" {
		values.Set("cluster", cluster)
	}
	if from != "" {
		values.Set("from", from)
	}
	return "/investigate?" + values.Encode()
}

// handleInvestigationAIPage serves the Investigation page's AI Analysis tab.
// It resolves the opaque issue selector against the currently cached scan
// exactly as POST /api/warroom/ai-analysis already does, and never calls
// kubeClientFor, refreshes the cluster, or otherwise performs a live
// Kubernetes read — a cached-scan-absent cluster renders a safe
// not-generated state instead.
func (srv *server) handleInvestigationAIPage(w http.ResponseWriter, r *http.Request) {
	cluster, ok := srv.warRoomCluster(r)
	if !ok {
		http.Error(w, "unknown cluster", http.StatusBadRequest)
		return
	}
	selector := r.URL.Query().Get("issue")
	if selector == "" {
		http.Error(w, "missing issue query parameter", http.StatusBadRequest)
		return
	}
	from := r.URL.Query().Get("from")

	state := srv.getState(cluster)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	data := srv.buildInvestigationAIPageData(scan, cluster, selector, from)
	if returned := srv.warRoomReturn(r.URL.Query().Get("return")); returned != "" && from != "incidents" {
		data.BackURL = returned
		data.investigationTabs = withInvestigationReturn(data.investigationTabs, returned)
	}
	if id := r.URL.Query().Get("snapshot"); id != "" && data.CanGenerate {
		// A snapshot the shown result was generated from is listed with that result,
		// not offered again as a preview; nor is one captured before that result
		// (a URL left over from an earlier preview), so it cannot become the next
		// request. Submission still validates any snapshot on its own.
		if snapshot, found := srv.evidenceSnapshots().get(id, cluster, selector); found && id != data.GenerationSnapshot && (data.Result == nil || snapshot.captured.After(data.resultGenerated)) && srv.currentSubmission(snapshot.submission) {
			if selection, err := findWarRoomAISelection(scan, cluster, srv.db, selector); err == nil {
				if capture, err := captureWarRoomAIEvidence(scan, cluster, srv.db, selection); err == nil && snapshot.matches(scan, capture) {
					data.Previewed = newPreviewedEvidence(snapshot)
				}
			}
		}
	}
	renderInvestigationAI(w, data)
}

func (srv *server) buildInvestigationAIPageData(scan *clusterScan, cluster, selector, from string) investigationAIPageData {
	enabled := srv.aiProvider != nil && srv.aiRuntime != nil && srv.aiRuntime.cache != nil
	tabs := investigationTabs{
		ActiveTab:    "ai",
		AIAvailable:  true,
		AIConfigured: enabled,
		AITabHref:    investigationAIHref(cluster, selector, from),
	}
	data := investigationAIPageData{
		investigationSidebarFields: srv.buildInvestigationSidebar(cluster, scan, from),
		investigationTabs:          tabs,
		IncidentEvidenceEnabled:    srv.incidentEvidenceEnabled,
		LogExcerptsAllowed:         srv.permitsLogExcerpts(),
		LocalLogReads:              srv.permitsLocalLogReads(),
		Selector:                   selector,
		Endpoint:                   warRoomAIEndpoint(cluster),
		EvidencePreviewEndpoint:    evidencePreviewEndpoint(cluster),
		LogSignalsPreviewEndpoint:  aiLogSignalsPreviewEndpoint(cluster),
		RefineEndpoint:             aiRefineEndpoint(cluster),
		AITimeoutMillis:            srv.aiTimeout.Milliseconds(),
	}
	// This tab never reads Kubernetes: its freshness is the last scan.
	if last := srv.getState(cluster).availability(time.Now()).LastScan; !last.IsZero() {
		data.ScannedAtMs = last.UnixMilli()
	}
	if enabled {
		data.RuntimeProvider, data.RuntimeModel = srv.aiRuntime.providerName, srv.aiRuntime.model
	}
	data.BackURL = "/warroom?cluster=" + url.QueryEscape(cluster)
	if from == "incidents" {
		data.BackURL = "/incidents?cluster=" + url.QueryEscape(cluster)
	}

	data = srv.resolveInvestigationAIState(data, scan, cluster, selector, from)
	data = srv.markAIPageHistorical(data, cluster)
	if data.EvidenceTabHref == "" {
		data.EvidenceTabHref = data.BackURL
	}

	if enabled && srv.aiRuntime.cache.isInFlight(cluster, selector) {
		data.Status = "GENERATING"
		data.CanGenerate = false
		data.Message = "Generating an analysis from the captured evidence. No cluster action will be performed."
	}
	data.StatusClass = strings.ToLower(strings.ReplaceAll(data.Status, "_", "-"))
	return data
}

// resolveInvestigationAIState fills in the Evidence/AI status fields of an
// otherwise-initialized investigationAIPageData. It mirrors the POST
// handler's own resolution order: resolve the selector against current
// server-computed issues, capture current sanitized evidence, and compare
// against the cached generation (if any) to decide GENERATED vs. STALE.
func (srv *server) resolveInvestigationAIState(data investigationAIPageData, scan *clusterScan, cluster, selector, from string) investigationAIPageData {
	if srv.aiProvider == nil || srv.aiRuntime == nil || srv.aiRuntime.cache == nil {
		data.Status = "NOT_CONFIGURED"
		data.Message = "AI analysis is disabled for this OpsCart installation."
		selection, err := findWarRoomAISelection(scan, cluster, srv.db, selector)
		if err == nil {
			data.EvidenceTabHref = investigationEvidenceHref(selection.Issue, cluster, from)
			populateInvestigationAIIdentity(&data, selection.Issue)
			data.StatusFacts = scanStatusFacts(scan, selection.Issue)
		}
		return data
	}

	entry, hasEntry := srv.aiRuntime.cache.latest(cluster, selector)
	if hasEntry && !srv.permitsCachedAI(entry) {
		hasEntry = false
	}
	selection, err := findWarRoomAISelection(scan, cluster, srv.db, selector)
	if err != nil {
		if hasEntry {
			populateInvestigationAIFromEntry(&data, entry)
			// The issue left the latest scan: identify it as the result captured it.
			if issue := entry.BaseCapture.Selection.Issue; issue.Type != "" {
				populateInvestigationAIIdentity(&data, issue)
				data.SeverityFromRecord = true
				data.EvidenceTabHref = investigationEvidenceHref(issue, cluster, from)
			}
			if entry.Refined && entry.RuntimeKey == srv.aiRuntime.key() && entry.BaseCapture.Hash == entry.BaseEvidenceHash &&
				entry.BaseCapture.Selection.Selector == selector && entry.ResolvedNamespace != "" && entry.ResolvedPodName != "" {
				if incident, episodeErr := warRoomAIIncident(srv.db, cluster, entry.BaseCapture.Selection.Fingerprint, entry.BaseCapture.Selection.Issue); episodeErr == nil &&
					incident.ReopenCount == entry.BaseCapture.Request.ReopenCount && incident.FirstSeen.Equal(entry.BaseCapture.Request.FirstDetected) {
					data.Status = "GENERATED"
					data.Message = warRoomAIRefinedDisclosure
					data.CurrentEvidence = cloneEvidenceItems(entry.BaseCapture.Request.Evidence)
					data.EvidenceTabHref = investigationEvidenceHref(entry.BaseCapture.Selection.Issue, cluster, from)
					if srv.permitsLogSignals() && !srv.incidentEvidenceEnabled {
						data.CanInvestigateDeeper = true
					}
					return data
				}
			}
			data.Status = "STALE"
			data.StaleReason = "This result is stale because the selected issue is no longer active."
			return data
		}
		data.Status = "NOT_GENERATED"
		data.Message = "The selected issue is no longer active or is not supported."
		return data
	}
	data.EvidenceTabHref = investigationEvidenceHref(selection.Issue, cluster, from)
	populateInvestigationAIIdentity(&data, selection.Issue)
	data.StatusFacts = scanStatusFacts(scan, selection.Issue)

	capture, err := captureWarRoomAIEvidence(scan, cluster, srv.db, selection)
	if err != nil {
		if hasEntry {
			populateInvestigationAIFromEntry(&data, entry)
			data.Status = "STALE"
			data.StaleReason = "This result is stale because current evidence is unavailable."
			return data
		}
		data.Status = "NOT_GENERATED"
		data.Message = warRoomAIUnavailableMessage(err)
		return data
	}
	data.CurrentEvidence = capture.Request.Evidence
	data.EvidenceCaptured = formatWarRoomAITime(capture.CapturedAt)

	// BaseEvidenceHash (not EvidenceHash) is the correct comparison here:
	// EvidenceHash is the full analysis-identity hash (base plus log_signals
	// for a refined result) used for provider-call dedup, while
	// BaseEvidenceHash is always just the current structured Kubernetes
	// evidence — the same kind of hash capture.Hash always is. Comparing a
	// combined refined hash directly against a freshly recomputed
	// base-only hash would make a refined result appear stale immediately
	// on the very next page render.
	if hasEntry && !entry.sameIncarnation(scan, capture) {
		populateInvestigationAIFromEntry(&data, entry)
		data.Status = "STALE"
		data.StaleReason = "This result is stale because the pod was replaced after it was generated."
		data.CanGenerate = true
		data.Regenerate = true
		return data
	}
	if hasEntry && entry.RuntimeKey == srv.aiRuntime.key() && entry.BaseEvidenceHash == capture.Hash {
		populateInvestigationAIFromEntry(&data, entry)
		data.Status = "GENERATED"
		if entry.Refined {
			data.Message = warRoomAIRefinedDisclosure
		} else {
			data.Message = "Analysis generated from the supplied read-only evidence."
		}
		data.CanGenerate = true
		data.Regenerate = true
		if srv.permitsLogSignals() && !srv.incidentEvidenceEnabled {
			if _, _, _, err := resolveAILogSignalsTargetWithFallback(scan, cluster, srv.db, selector, srv.aiRuntime.cache); err == nil {
				data.CanInvestigateDeeper = true
			}
		}
		return data
	}
	if hasEntry {
		populateInvestigationAIFromEntry(&data, entry)
		data.Status = "STALE"
		data.StaleReason = "New evidence is available. Regenerate to analyze the latest observations."
		data.CanGenerate = true
		data.Regenerate = true
		return data
	}

	data.Status = "NOT_GENERATED"
	data.Message = "Ready to analyze the selected issue using the current sanitized evidence."
	data.CanGenerate = true
	return data
}

// populateInvestigationAIIdentity renders the issue's generic identity
// (workload/pod/container, namespace, or node/condition) so the template can
// render each conditionally without leaving empty pod/container fields.
func populateInvestigationAIIdentity(data *investigationAIPageData, issue warRoomIssue) {
	data.IssueType = issue.Type
	data.Namespace = issue.Namespace
	data.Severity = issue.Severity
	switch {
	case issue.IsNode:
		data.NodeScoped = true
		data.NodeName = issue.Resource
		data.NodePool = issue.NodePool
	case isNamespaceFinding(issue):
		data.NamespaceScoped = true
	default:
		data.PodName = issue.Resource
		data.ContainerName = issue.Container
		data.WorkloadLabel = issue.WorkloadKind + "/" + issue.WorkloadName
	}
	data.Identity = warRoomAIIdentity(issue)
}

// populateInvestigationAIFromEntry renders a cached generation exactly as it
// was produced: its own provider/model, its own generation-time evidence,
// and its own result — never the current scan's evidence. entry is already
// a defensively cloned copy (see warRoomAICache.latest), so this never
// mutates cache-owned storage.
func populateInvestigationAIFromEntry(data *investigationAIPageData, entry warRoomAICacheEntry) {
	if data.Identity == "" {
		data.Identity = entry.IssueIdentity
	}
	data.Provider = entry.Provider
	data.Model = entry.Model
	data.EvidenceCaptured = formatWarRoomAITime(entry.EvidenceCaptured)
	data.GeneratedAt = formatWarRoomAITime(entry.GeneratedAt)
	data.GenerationEvidence = entry.Evidence
	data.GenerationSnapshot = entry.SnapshotID
	data.resultGenerated = entry.GeneratedAt
	data.ConfidenceClass = warRoomAIConfidenceClass(entry.Response.Confidence)
	data.Refined = entry.Refined
	data.IncidentResult = entry.IncidentEvidence
	response := entry.Response
	data.Result = &response
}

// aiLogSignalsPreviewEndpoint and aiRefineEndpoint build the log-signals
// preview and refine endpoint URLs, mirroring warRoomAIEndpoint's
// cluster-query-param convention.
func aiLogSignalsPreviewEndpoint(cluster string) string {
	values := url.Values{}
	if cluster != "" {
		values.Set("cluster", cluster)
	}
	if encoded := values.Encode(); encoded != "" {
		return "/api/investigation/ai/log-signals/preview?" + encoded
	}
	return "/api/investigation/ai/log-signals/preview"
}

func aiRefineEndpoint(cluster string) string {
	values := url.Values{}
	if cluster != "" {
		values.Set("cluster", cluster)
	}
	if encoded := values.Encode(); encoded != "" {
		return "/api/investigation/ai/refine?" + encoded
	}
	return "/api/investigation/ai/refine"
}

var getInvestigationAITmpl = sync.OnceValue(func() *template.Template {
	return template.Must(
		template.New("investigation_ai.html").
			Funcs(template.FuncMap{
				"issueTypeLabel": issueTypeLabel,
				"rowOf":          rowOf,
				"count":          countLabel,
				// inc turns a template range's 0-based index into a 1-based
				// display number for causes/checks — html/template has no
				// arithmetic operators of its own.
				"inc": func(i int) int { return i + 1 },
			}).
			ParseFS(templateFS,
				"templates/base.html",
				"templates/sidebar.html",
				"templates/investigation_header.html",
				"templates/investigation_summary.html",
				"templates/investigation_tabs.html",
				"templates/investigation_ai.html"),
	)
})

func renderInvestigationAI(w http.ResponseWriter, data investigationAIPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	var buf strings.Builder
	if err := getInvestigationAITmpl().Execute(&buf, data); err != nil {
		log.Printf("investigation ai template: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Write([]byte(buf.String()))
}
