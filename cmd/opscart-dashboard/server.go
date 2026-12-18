package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awspricing "github.com/aws/aws-sdk-go-v2/service/pricing"
	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/billing"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	"golang.org/x/sync/singleflight"
	"k8s.io/client-go/kubernetes"
)

//go:embed templates
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

var getAWSPricingProvider = sync.OnceValue(func() analyzer.PricingProvider {
	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsconfig.WithRegion("us-east-1"))
	if err != nil {
		log.Printf("AWS pricing configuration unavailable: %v", err)
		return nil
	}
	return analyzer.NewAWSPricingProvider(awspricing.NewFromConfig(awsCfg), 24*time.Hour)
})

func displayName(ctx string) string {
	if ctx == "" {
		return "current-context"
	}
	return ctx
}

// ── Full scan result ──────────────────────────────────────────────────────────

func (s *clusterScan) monthlyPodCount() int {
	if s == nil || s.report == nil {
		return 0
	}
	n := 0
	for _, ns := range s.report.NamespaceCosts {
		n += ns.PodCount
	}
	return n
}

// wasteTotal preserves the legacy API definition (excludes ReplicaSets).
func (s *clusterScan) wasteTotal() int {
	if s == nil || s.wasteAudit == nil {
		return -1 // -1 signals "data not available"
	}
	return s.wasteAudit.TotalWasteItems
}

func (s *clusterScan) securityScore() int {
	if s == nil || s.cisResult == nil {
		return -1
	}
	return s.cisResult.Score
}

// ── Server ────────────────────────────────────────────────────────────────────

type server struct {
	clusterList             []string
	mu                      sync.RWMutex
	states                  map[string]*dashboardState
	db                      store.Store
	retentionDays           int
	dbPersistent            bool
	auth                    *authConfig
	aiProvider              aianalysis.AIProvider
	aiRuntime               *warRoomAIRuntime
	snapshotsOnce           sync.Once
	snapshots               *evidenceSnapshotStore
	backgroundWG            sync.WaitGroup
	incidentEvidenceEnabled bool
	logTransmission         aianalysis.LogTransmission
	logsEnabled             bool
	kubeClientFor           kubeClientFactory
	kubeConfigFor           kubeConfigResolver // the config source of kubeClientFor
	clientRetry             clientRetry
	liveness                acquisition.Liveness // zero uses the defaults
	podLogReader            podLogReaderFunc
	investigationMu         sync.RWMutex
	latestInvestigation     investigationObservation

	// aiLogSignalsPreviewCache and aiOperationCooldown back the operator-
	// approved log-derived-evidence refinement flow (ai_log_signals.go,
	// ai_log_preview_cache.go, ai_refine.go). Both are cheap, in-memory,
	// and harmless when AI analysis is disabled — their handlers already
	// gate on srv.aiProvider/srv.aiRuntime first.
	aiLogSignalsPreviewCache *aiLogSignalsPreviewCache
	aiOperationCooldown      *aiOperationCooldown
	// aiRefineGroup shares one provider call across concurrent/retried
	// identical refinements (see ai_refine.go). Its zero value is ready to
	// use — no constructor needed.
	aiRefineGroup singleflight.Group
	// aiTimeout bounds the shared refinement provider call
	// (performAIRefine, ai_refine.go) under a server-owned context —
	// never an unbounded context.Background() alone, and never any one
	// browser request's own context. It is preserved from the operator's
	// validated aianalysis.Config.Timeout (see main.go and
	// configureAITimeout below) — deliberately not a second, unrelated
	// timeout environment variable. Must be positive; see
	// configureAITimeout.
	aiTimeout time.Duration

	// billingConfig is the validated Azure billing configuration loaded at
	// startup (see billing_runtime.go, main.go) — nil when
	// OPSCART_AZURE_BILLING_CONFIG is unset, meaning billing stays disabled
	// for every cluster, the documented default. Read-only after startup.
	billingConfig *billing.Config

	// kubectlContexts maps a cluster alias to the kubeconfig context kubectl
	// should target. An alias missing here has no known context (Nodes page
	// kubectl command, nodes_kubectl.go).
	kubectlContexts map[string]string
}

func newServer(clusterList []string, db store.Store, retentionDays int, dbPersistent bool) *server {
	auth, err := resolveAuthConfig()
	if err != nil {
		log.Fatalf("auth: %v", err)
	}
	logAuthConfig(auth)
	return &server{
		clusterList:   clusterList,
		states:        make(map[string]*dashboardState),
		db:            db,
		retentionDays: retentionDays,
		dbPersistent:  dbPersistent,
		auth:          auth,
		logsEnabled:   logPreviewEnabledFromEnv(),
		// A safe, always-positive default so aiTimeout is never zero
		// before (or absent) AI configuration applies its own validated
		// value via configureAITimeout — see that method's doc comment.
		aiTimeout: aianalysis.DefaultTimeout,

		kubectlContexts: legacyKubectlContexts(clusterList),
		kubeClientFor: func(ctx string, localCounters *apiCounters) (kubernetes.Interface, error) {
			return kubeClientWithCounters(ctx, localCounters)
		},
		kubeConfigFor:            kubeConfigFor,
		podLogReader:             readPodLogs,
		aiLogSignalsPreviewCache: newAILogSignalsPreviewCache(aiLogSignalsPreviewCacheCapacity, aiLogSignalsPreviewTTL, time.Now),
		aiOperationCooldown:      newAIOperationCooldown(aiOperationCooldownWindow, time.Now),
	}
}

// configureAITimeout sets the shared-refinement provider timeout (see
// aiTimeout's doc comment) from the operator's own configuration. Callers
// pass aianalysis.Config.Timeout directly — aianalysis.NewAIProvider
// already rejects a non-positive Config.Timeout before an AI provider is
// ever constructed (see pkg/aianalysis/factory.go), so a non-positive
// value reaching here indicates a construction bug, not a runtime
// condition to silently recover from. It returns an error rather than
// terminating the process itself: a server/configuration helper must
// leave that decision to its caller (main.go).
func (srv *server) configureAITimeout(timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("AI timeout must be positive")
	}
	srv.aiTimeout = timeout
	return nil
}

func (srv *server) getState(ctx string) *dashboardState {
	srv.mu.RLock()
	s := srv.states[ctx]
	srv.mu.RUnlock()
	if s != nil {
		return s
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if s = srv.states[ctx]; s != nil {
		return s
	}
	s = &dashboardState{ctx: ctx, db: srv.db, retentionDays: srv.retentionDays}

	// costAnalyzer is this cluster's persistent Cost/pricing runtime (docs/08
	// Phase 4D.6) — constructed once here, before s is published to
	// srv.states below, and never reassigned afterward (same no-lock
	// convention as acquisition/coordinator in dashboardState's doc
	// comments). SetCloudProviderOverride/SetPricingProvider are configured
	// here, exactly once, for the same reason: both are documented as
	// construction-time-only calls that must complete before this analyzer
	// is shared across the legacy scan loop and the Coordinator.
	s.costAnalyzer = analyzer.NewNodePoolCostAnalyzer(region)
	providerOverride, _ := analyzer.ParseCloudProviderOverride(cloudProvider)
	s.costAnalyzer.SetCloudProviderOverride(providerOverride)
	if pricingSource == "aws-api" {
		s.costAnalyzer.SetPricingProvider(getAWSPricingProvider())
	}

	srv.states[ctx] = s
	return s
}

func (srv *server) activeCtx(r *http.Request) string {
	if ctx := r.URL.Query().Get("cluster"); ctx != "" && ctx != displayName("") {
		return ctx
	}
	return srv.clusterList[0]
}

// lastViewedCookieName holds the Unix-seconds timestamp of the last time
// this browser loaded the Overview page, used as the cursor for the
// "what's changed since last scan" feed.
const lastViewedCookieName = "opscart_last_viewed"

// lastViewedMaxAge is how long the cursor cookie persists — long enough to
// survive a browser restart, since it's a "last visit" marker, not a
// session token.
const lastViewedMaxAge = 30 * 24 * time.Hour

// readLastViewedCursor reads the lastViewedCookieName cookie and returns the
// time it encodes. A missing or unparseable cookie (first-ever visit, or a
// tampered/stale value) defaults to 24h ago so first-time visitors see a
// day of history instead of nothing.
func readLastViewedCursor(r *http.Request) time.Time {
	c, err := r.Cookie(lastViewedCookieName)
	if err != nil {
		return time.Now().Add(-24 * time.Hour)
	}
	sec, err := strconv.ParseInt(c.Value, 10, 64)
	if err != nil {
		return time.Now().Add(-24 * time.Hour)
	}
	return time.Unix(sec, 0)
}

func setLastViewedCursor(w http.ResponseWriter, at time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:   lastViewedCookieName,
		Value:  strconv.FormatInt(at.Unix(), 10),
		Path:   "/",
		MaxAge: int(lastViewedMaxAge.Seconds()),
	})
}

func (srv *server) handleOverviewPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if srv.isFleetRequest(r) {
		srv.handleFleet(w, r)
		return
	}
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)

	state.mu.RLock()
	scan, completed := state.scan, state.observation.CompletedAt
	state.mu.RUnlock()

	if scan == nil {
		if err := state.refresh(srv.clusterList); err != nil {
			srv.writeUnavailable(w, r, ctx)
			return
		}
		state.mu.RLock()
		scan, completed = state.scan, state.observation.CompletedAt
		state.mu.RUnlock()
	}

	since := readLastViewedCursor(r)
	data := buildOverviewData(scan, ctx, srv.clusterList, srv.db, since)
	if !completed.IsZero() {
		data.ScannedAtMS = completed.UnixMilli()
	}
	if srv.db != nil {
		if earliest, err := store.GetEarliestRetainedObservation(srv.db, ctx); err == nil && !earliest.IsZero() {
			data.EarliestRetainedObservation = earliest.Local().Format("2006-01-02 15:04 MST")
		}
	}
	if srv.retentionDays <= 0 {
		data.ConfiguredRetention = "Forever"
	} else {
		data.ConfiguredRetention = fmt.Sprintf("%d days", srv.retentionDays)
	}
	if srv.dbPersistent {
		data.StorageMode = "Persistent"
	} else {
		data.StorageMode = "Ephemeral"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")

	var buf strings.Builder
	if err := getOverviewTmpl().Execute(&buf, data); err != nil {
		log.Printf("overview template: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}

	// Set the cursor to now only after using the previous value to query
	// changes above — otherwise this request's own changes would never be
	// visible as "new".
	setLastViewedCursor(w, time.Now())

	w.Write([]byte(buf.String()))
}

func (srv *server) newMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleOverviewPage)
	mux.Handle("/static/", http.FileServer(http.FS(staticFS)))
	mux.HandleFunc("/fleet", srv.handleFleet)
	mux.HandleFunc("/refresh", srv.handleRefresh)
	mux.HandleFunc("/api/report", srv.handleReportJSON)
	mux.HandleFunc("/api/overview", srv.handleOverview)
	mux.HandleFunc("/api/summary", srv.handleSummary)
	mux.HandleFunc("/api/warroom", srv.handleWarRoom)
	mux.HandleFunc("/api/warroom/ai-analysis", srv.handleWarRoomAIAnalysis)
	mux.HandleFunc("/api/warroom/ai-evidence-preview", srv.handleEvidencePreview)
	mux.HandleFunc("/api/investigation/ai/log-signals/preview", srv.handleAILogSignalsPreview)
	mux.HandleFunc("/api/investigation/ai/refine", srv.handleAIRefine)
	mux.HandleFunc("/warroom", srv.handleWarRoomPage)
	mux.HandleFunc("/infrastructure", srv.handleInfrastructurePage)
	mux.HandleFunc("/infrastructure/capacity-placements", srv.handleCapacityPlacements)
	mux.HandleFunc("/infrastructure/capacity-candidates", srv.handleCapacityCandidates)
	mux.HandleFunc("/infrastructure/node-pods", srv.handleNodePods)
	mux.HandleFunc("/infrastructure/node-incidents", srv.handleNodeIncidents)
	mux.HandleFunc("/namespaces", srv.handleNamespacesPage)
	mux.HandleFunc("/optimizations", srv.handleOptimizationsPage)
	mux.HandleFunc("/node-optimization", srv.handleNodeOptimizationPage)
	mux.HandleFunc("/node-optimization/evidence", srv.handleNodeOptimizationEvidencePage)
	mux.HandleFunc("/investigate", srv.handleInvestigationPage)
	mux.HandleFunc("/api/investigation/logs", srv.handleInvestigationLogs)
	mux.HandleFunc("/incidents", srv.handleIncidentsPage)
	mux.HandleFunc("/incidents/export.csv", srv.handleIncidentsExport)
	mux.HandleFunc("/security", srv.handleSecurityPage)
	mux.HandleFunc("/waste", srv.handleWastePage)
	mux.HandleFunc("/api/resource-efficiency/export", srv.handleResourceEfficiencyExport)
	mux.HandleFunc("/settings", srv.handleSettingsPage)
	mux.HandleFunc("/settings/diagnostics", srv.handleDiagnostics)
	mux.HandleFunc("/metrics", srv.handleMetrics)
	mux.HandleFunc("/diagnostics", srv.handleDiagnosticsRedirect)

	// /healthz is registered on the unwrapped top-level mux so kubelet
	// liveness/readiness probes succeed without credentials; every other
	// route is served through the authenticated sub-mux.
	top := http.NewServeMux()
	top.HandleFunc("/healthz", srv.handleHealth)
	top.Handle("/", basicAuthMiddleware(srv.auth, srv.requireConfiguredCluster(srv.withStaleNotice(mux))))
	return top
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────

func (srv *server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/costs" {
		http.NotFound(w, r)
		return
	}
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)

	// A cached-billing-rows page/size was requested: this branch is
	// strictly cache-only and must be handled BEFORE the empty-HTML
	// fallback below, which calls state.refresh() (an Azure/Kubernetes
	// acquisition call). Falling through into that fallback would mean a
	// pagination link — Previous/Next, or a typed-in ?billingPage= URL —
	// could trigger a real refresh merely because this cluster's page
	// cache happened to be empty. It never does: renderCachedBillingPage
	// reads only state.scan and billing.Runtime.Snapshot() (itself a
	// cached read, never a network call), and renders a safe placeholder
	// instead of a scan if this cluster has no cached scan yet.
	if billingPage, billingPageSize, requested := billingPaginationParams(r); requested {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		fmt.Fprint(w, srv.renderCachedBillingPage(state, ctx, billingPage, billingPageSize))
		return
	}

	state.mu.RLock()
	page := state.htmlPage
	state.mu.RUnlock()

	if page == "" {
		if err := state.refresh(srv.clusterList); err != nil {
			srv.writeUnavailable(w, r, ctx)
			return
		}
		state.mu.RLock()
		page = state.htmlPage
		state.mu.RUnlock()
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	fmt.Fprint(w, page)
}

// renderCachedBillingPage renders the Cost page for a billing-rows
// pagination request using ONLY whatever is already cached for this
// cluster context — never triggering a scan refresh or a billing refresh.
// If this cluster has no cached scan yet (e.g. its first hit is a
// pagination link before an unpaginated /costs visit populated the
// cache), it renders a minimal, explicit "not loaded yet" placeholder
// instead of a mostly-empty full page — still without triggering any
// refresh, and still preserving ctx in its own link back to /costs.
func (srv *server) renderCachedBillingPage(state *dashboardState, ctx string, billingPage, billingPageSize int) string {
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	if scan == nil {
		return renderBillingPaginationUnavailablePage(ctx)
	}

	var billingSnapshot billing.Snapshot
	if state.billingRuntime != nil {
		billingSnapshot = state.billingRuntime.Snapshot()
	}
	return renderCostPage(scan, ctx, srv.clusterList, billingSnapshot, state.billingRuntime != nil, billingPage, billingPageSize)
}

// renderBillingPaginationUnavailablePage is the safe fallback a billing-
// rows pagination request renders when this cluster has no cached scan
// yet. It must never itself trigger the refresh that would populate that
// cache — see handleDashboard and renderCachedBillingPage.
func renderBillingPaginationUnavailablePage(activeCtx string) string {
	costsURL := "/costs"
	if activeCtx != "" {
		costsURL += "?cluster=" + url.QueryEscape(activeCtx)
	}
	return `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Cost Intelligence</title></head><body><main class="main"><p class="section-note">No cached scan is available yet for this cluster. Billing-rows pagination reads only already-cached data and never triggers a refresh. Open <a href="` +
		template.HTMLEscapeString(costsURL) +
		`">the Cost page</a> to load the initial scan, then retry pagination.</p></main></body></html>`
}

// billingPaginationParams reports whether the request asked for a specific
// cached-billing-rows page (?billingPage=N) or page size
// (?billingPageSize=N). A malformed value is treated the same as an absent
// one (0) rather than rejected — paginateBillingRows already validates and
// bounds 0/out-of-range values into a safe default.
func billingPaginationParams(r *http.Request) (page, pageSize int, requested bool) {
	q := r.URL.Query()
	pageStr := q.Get("billingPage")
	sizeStr := q.Get("billingPageSize")
	if pageStr == "" && sizeStr == "" {
		return 0, 0, false
	}
	if n, err := strconv.Atoi(pageStr); err == nil {
		page = n
	}
	if n, err := strconv.Atoi(sizeStr); err == nil {
		pageSize = n
	}
	return page, pageSize, true
}

func (srv *server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST /refresh", http.StatusMethodNotAllowed)
		return
	}
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	if err := state.refresh(srv.clusterList); err != nil {
		srv.writeUnavailable(w, r, ctx)
		return
	}
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"scanned_at":         scan.report.Timestamp.Format(time.RFC3339),
		"total_monthly_cost": scan.report.TotalMonthlyCost,
	})
}

func (srv *server) handleReportJSON(w http.ResponseWriter, r *http.Request) {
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

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(scan.report); err != nil {
		log.Printf("json encode error: %v", err)
	}
}

// handleOverview returns lightweight KPI JSON for monitoring systems.
//
//	GET /api/overview[?cluster=<ctx>]
//	{"total_monthly_cost":..., "node_pool_count":..., "namespace_count":..., "last_scanned":...}
func (srv *server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	if scan == nil {
		http.Error(w, "no data — POST /refresh first", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"total_monthly_cost": scan.report.TotalMonthlyCost,
		"node_pool_count":    len(scan.report.NodePoolCosts),
		"namespace_count":    len(scan.report.NamespaceCosts),
		"last_scanned":       scan.report.Timestamp.Format(time.RFC3339),
	})
}

// handleSummary returns the six top-line metrics shown in the KPI bar.
//
//	GET /api/summary[?cluster=<ctx>]
//	{"monthly_cost":..., "waste_total":..., "security_score":..., "cluster_count":..., "pod_count":...}
func (srv *server) handleSummary(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	if scan == nil {
		http.Error(w, "no data — POST /refresh first", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"monthly_cost":           scan.report.TotalMonthlyCost,
		"waste_total":            scan.wasteTotal(),
		"waste_total_definition": "legacy finding count excluding ReplicaSets; includes Pod failure findings",
		"waste_counts":           analyzer.BuildWastePresentation(scan.wasteAudit).Counts,
		"waste_audit_available":  scan.wasteAudit != nil,
		"security_score":         scan.securityScore(),
		"cluster_count":          len(srv.clusterList),
		"pod_count":              scan.monthlyPodCount(),
	})
}

func (srv *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	persistence := "ephemeral"
	if srv.dbPersistent {
		persistence = "persistent"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"status":"ok","persistence":"%s"}`, persistence)
}

type sidebarData struct {
	DashHref        string
	CostsHref       string
	InfraHref       string
	NsHref          string
	OptHref         string
	WasteHref       string
	SecurityHref    string
	IncidentsHref   string
	DiagnosticsHref string
	SettingsHref    string
	WrHref          string
	ActivePage      string
	ClusterName     string
	Clusters        []sidebarCluster
	CriticalCount   int
}

type sidebarCluster struct {
	Href     string
	Label    string
	IsActive bool
	sidebarScope
}

// sidebarScope overrides the picker's "All clusters" destination for a page
// that has its own aggregate view. Zero means the Fleet overview. It rides on
// the cluster entries because every page struct that renders the shared
// sidebar already supplies them; the template reads the first entry.
type sidebarScope struct {
	AllHref    string
	AllCurrent bool
}

// calcIncidentScore returns 0-100 score. Lower = worse.
// 100 = perfect, 0 = critical failure.
func calcIncidentScore(scan *clusterScan) (score int, color string, label string) {
	if scan == nil {
		return 100, "green", "No Data"
	}

	penalties := 0

	// War Room issues
	issues := collectWarRoomIssues(scan, 0)
	crashLoops := 0
	imagePulls := 0
	oomKills := 0
	unprotectedNS := 0

	for _, issue := range issues {
		switch store.CanonicalIssueType(issue.Type) {
		case store.IssueCrashLoop:
			crashLoops++
		case store.IssueImagePullBackOff:
			imagePulls++
		case store.IssueOOMKilled:
			oomKills++
		case store.IssueUnprotectedNamespace:
			unprotectedNS++
		}
	}

	// Crash loops: -8 each, cap at -40
	crashPenalty := crashLoops * 8
	if crashPenalty > 40 {
		crashPenalty = 40
	}
	penalties += crashPenalty

	// Image pull failures: -5 each, cap at -20
	imagePenalty := imagePulls * 5
	if imagePenalty > 20 {
		imagePenalty = 20
	}
	penalties += imagePenalty

	// OOM kills: -5 each, cap at -15
	oomPenalty := oomKills * 5
	if oomPenalty > 15 {
		oomPenalty = 15
	}
	penalties += oomPenalty

	// Unprotected namespaces: -4 each, cap at -12
	nsPenalty := unprotectedNS * 4
	if nsPenalty > 12 {
		nsPenalty = 12
	}
	penalties += nsPenalty

	// Node conditions: uses scan.nodeHealth directly rather than the
	// DB-backed War Room node-issue query. calcIncidentScore runs before
	// this scan's node incidents are persisted (see refresh() in scan.go),
	// so a DB query here would read the PREVIOUS scan's data, not this
	// one — scan.nodeHealth is what this scan pass actually observed.
	criticalNodes, highNodes := 0, 0
	for _, finding := range scan.nodeHealth {
		switch sev, _ := models.NodeConditionSeverity(finding.ConditionType); sev {
		case "critical":
			criticalNodes++
		case "high":
			highNodes++
		}
	}
	// Critical node conditions (e.g. Ready=False): -10 each, cap at -30
	nodeCriticalPenalty := criticalNodes * 10
	if nodeCriticalPenalty > 30 {
		nodeCriticalPenalty = 30
	}
	penalties += nodeCriticalPenalty
	// High node conditions (pressure/network): -4 each, cap at -12
	nodeHighPenalty := highNodes * 4
	if nodeHighPenalty > 12 {
		nodeHighPenalty = 12
	}
	penalties += nodeHighPenalty

	// Waste: orphaned PVCs -1 each, cap at -5
	if scan.wasteAudit != nil {
		pvcPenalty := len(scan.wasteAudit.OrphanedPVCs)
		if pvcPenalty > 5 {
			pvcPenalty = 5
		}
		penalties += pvcPenalty
	}

	// CIS security score penalty
	if scan.cisResult != nil {
		if scan.cisResult.Score < 30 {
			penalties += 20
		} else if scan.cisResult.Score < 50 {
			penalties += 10
		} else if scan.cisResult.Score < 70 {
			penalties += 5
		}
	}

	score = 100 - penalties
	if score < 0 {
		score = 0
	}

	// Color + label bands
	switch {
	case score >= 80:
		return score, "green", "Healthy"
	case score >= 60:
		return score, "yellow", "Needs Attention"
	case score >= 40:
		return score, "orange", "Degraded"
	default:
		return score, "red", "Critical"
	}
}

// countCriticalIssues returns the number of critical issues in War Room data.
// Used by buildSidebar to display the red badge on the War Room nav item.
func countCriticalIssues(scan *clusterScan) int {
	if scan == nil {
		return 0
	}
	issues := collectWarRoomIssues(scan, 0)
	count := 0
	for _, issue := range issues {
		if issue.Severity == "critical" {
			count++
		}
	}
	// Node conditions aren't in collectWarRoomIssues (that one requires DB
	// access to correlate against persisted incidents — see
	// collectActiveNodeWarRoomIssues). Count directly from this scan's
	// observed node findings instead.
	for _, finding := range scan.nodeHealth {
		if sev, _ := models.NodeConditionSeverity(finding.ConditionType); sev == "critical" {
			count++
		}
	}
	return count
}

func sidebarBasePath(activePage string) string {
	switch activePage {
	case "infrastructure":
		return "/infrastructure"
	case "namespaces":
		return "/namespaces"
	case "optimizations":
		return "/optimizations"
	case "node-optimization":
		return "/node-optimization"
	case "warroom":
		return "/warroom"
	case "costs":
		return "/costs"
	case "incidents":
		return "/incidents"
	case "security":
		return "/security"
	case "waste":
		return "/waste"
	case "diagnostics":
		return "/settings/diagnostics"
	case "settings":
		return "/settings"
	default:
		return "/"
	}
}

// buildSidebar returns a complete <aside>…</aside> sidebar, shared by all sub-pages.
func buildSidebar(activePage, activeCtx, clusterName string, clusterList []string, criticalCount int) string {
	return renderSidebar(sidebarDataFor(activePage, activeCtx, clusterName, clusterList, criticalCount))
}

func sidebarDataFor(activePage, activeCtx, clusterName string, clusterList []string, criticalCount int) sidebarData {
	q := ""
	if activeCtx != "" {
		q = "?cluster=" + url.QueryEscape(activeCtx)
	}

	basePath := sidebarBasePath(activePage)

	var clusters []sidebarCluster
	if len(clusterList) > 1 {
		for _, ctx := range clusterList {
			label := displayName(ctx)
			clusters = append(clusters, sidebarCluster{
				Href:     basePath + "?" + url.Values{"cluster": {ctx}}.Encode(),
				Label:    label,
				IsActive: ctx == activeCtx,
			})
		}
	}

	data := sidebarData{
		DashHref:        "/" + q,
		CostsHref:       "/costs" + q,
		InfraHref:       "/infrastructure" + q,
		NsHref:          "/namespaces" + q,
		OptHref:         "/node-optimization" + q,
		WrHref:          "/warroom" + q,
		IncidentsHref:   "/incidents" + q,
		DiagnosticsHref: "/settings/diagnostics" + q,
		SettingsHref:    "/settings" + q,
		SecurityHref:    "/security" + q,
		WasteHref:       "/waste" + q,
		ActivePage:      activePage,
		ClusterName:     clusterName,
		Clusters:        clusters,
		CriticalCount:   criticalCount,
	}
	return data
}

func renderSidebar(data sidebarData) string {
	var buf strings.Builder
	if err := getSidebarTmpl().Execute(&buf, data); err != nil {
		log.Printf("sidebar template: %v", err)
		return ""
	}
	return buf.String()
}

var getSidebarTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(
		template.New("sidebar.html").
			ParseFS(templateFS, "templates/sidebar.html"),
	)
})

// ── Overview page (executive summary) ─────────────────────────────────────────

type overviewPageData struct {
	Impact          overviewTriage
	ReviewResources int

	HasPodAudit, HasSecurityScore, HasWasteAudit, HasCapacity bool
	HasRequests, HasNetworkAudit                              bool
	ActivityAvailable                                         bool
	ClusterName                                               string
	ActiveCtx                                                 string
	ClusterList                                               []costClusterLink
	DashURL                                                   string
	InfraURL                                                  string
	NSsURL                                                    string
	OptURL                                                    string
	WrURL                                                     string
	CostsURL                                                  string
	ScannedAtMS                                               int64
	CostsHref                                                 string
	VerdictLine1                                              string
	VerdictLine2                                              string

	// Sidebar aliases (matches sidebar.html template)
	DashHref        string
	InfraHref       string
	NsHref          string
	OptHref         string
	WrHref          string
	IncidentsHref   string
	SecurityHref    string
	WasteHref       string
	DiagnosticsHref string
	SettingsHref    string
	ActivePage      string
	Clusters        []sidebarCluster

	// KPI bar
	CriticalCount                int
	SavingsPotential             float64
	SecurityScore                int
	SecurityColor                string
	ReviewFindings               int // Resource Efficiency findings; excludes operational
	MonthlyCost                  float64
	CostAvailable                bool
	CostCoverage                 string
	PrivilegedContainers         int
	NonRootNotExplicitlyEnforced int
	UnprotectedNamespaceCount    int
	NodeOptimizationAvailable    bool
	// NodeOptimizationProvenCount and NodeOptimizationAggregateSavingsText are
	// optional enrichments of the connected-copy card: they only read the
	// already-computed Status/SavingsProjection fields (see
	// buildOverviewData), never re-derive simulation or pricing logic.
	NodeOptimizationHasProvenCandidate   bool
	NodeOptimizationProvenCount          int
	NodeOptimizationHasAggregateSavings  bool
	NodeOptimizationAggregateSavingsText string

	// Incident Score
	IncidentScore      int
	IncidentScoreColor string
	IncidentScoreLabel string

	// Top 5 Things to Fix
	TopIssues []topIssue
	Trend     *store.OverviewTrend

	// "If you only fix one thing today" banner + Situation Briefing
	// "Highest Priority" fact — mirrors TopIssues[0] after enrichment.
	HasTopIssue    bool
	TopIssueName   string // resource name, or Namespace for unprotected_namespace/idle_namespace
	TopIssueNS     string
	TopIssueTrend  string
	TopIssueReopen int

	// Trend deltas formatted for template display: "+N"/"-N", or "" when
	// there's no history or no change.
	CostDeltaText          string
	IncidentScoreDeltaText string
	SecurityScoreDeltaText string

	// Memory scoreboard + cluster-wide recent activity
	Scoreboard                  *store.MemoryScoreboard
	RecentEvents                []changeLine
	EarliestRetainedObservation string
	ConfiguredRetention         string
	StorageMode                 string

	// What's changed since this browser last loaded the Overview page
	ChangesSinceLastView []changeLine
	LastViewedLabel      string

	// Namespace Health + Workload Health grid
	NamespaceHealthList []namespaceHealth
	WorkloadHealthGrid  []workloadHealthCell

	// War Room featured issue
	FeaturedIssues []warRoomIssue
	HasFeatured    bool

	// Cluster Summary
	NodePoolCount     int
	PodCount          int
	CPUUtilization    int
	MemUtilization    int
	UtilizationStatus string
	NamespaceCount    int

	// Version + branding
	Version string
}

type topIssue struct {
	NamespaceTotal, Recurring int
	RankReason                string
	Rank                      int
	Title                     string
	Subtitle                  string
	Action                    string
	Severity                  string // "critical" | "high" | "medium" | "low"
	SeverityLbl               string // "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
	CountText                 string // "8 pods", "~$40/mo", "14 checks"
	URL                       string
	ButtonLabel               string // "Fix now →" | "View all N →" | "View →" (aggregated rows)
	GroupSize                 int    // number of underlying pods/incidents this row represents; 0 for aggregated rows

	// Matching key for cross-referencing this row against the incident
	// registry (db.QueryIncidents) in enrichTopIssues. Empty for rows with
	// no single corresponding incident — the aggregated orphaned-PVCs/
	// security-score/zero-replica rows below aren't tied to one resource.
	Namespace string
	Resource  string
	IssueType string
	IsNode    bool

	// Enriched from the incident registry by enrichTopIssues, matched via
	// Namespace+Resource+IssueType above. Zero-valued when no match was
	// found (including for rows with no matching key at all).
	FirstDetectedLabel string
	ReopenCountVal     int // named _Val to read distinctly from store.IncidentSummary.ReopenCount
	TrendVal           string
	MemoryLine         string // "First detected 7d ago · accelerating"
}

func convertToSidebarClusters(clusterList []string, activeCtx, basePath string) []sidebarCluster {
	if len(clusterList) <= 1 {
		return nil
	}
	var out []sidebarCluster
	for _, ctx := range clusterList {
		label := displayName(ctx)
		out = append(out, sidebarCluster{
			Href:     basePath + "?" + url.Values{"cluster": {ctx}}.Encode(),
			Label:    label,
			IsActive: ctx == activeCtx,
		})
	}
	return out
}

func buildOverviewData(scan *clusterScan, activeCtx string, clusterList []string, db store.Store, since time.Time) overviewPageData {

	clusterName := displayName(activeCtx)
	var monthlyCost, savings float64
	var costAvailable bool
	var costCoverage string
	var podCount, nsCount, nodePoolCount int
	var cpuUtil, memUtil int
	var hasRequests bool
	var reviewFindings, reviewResources, securityScore, secFailed int
	var wrIssues []warRoomIssue
	var featuredIssues []warRoomIssue
	var criticalCount int
	var privilegedContainers, runningAsRoot, unprotectedNamespaces int
	if scan != nil {
		// NamespaceCount is the authoritative Kubernetes namespace inventory
		// (scan.namespaceCount, set from the ClusterSnapshot in
		// buildClusterScan) — deliberately read unconditionally here, not
		// inside the `scan.report != nil` block below: it must never depend
		// on Cost Intelligence having produced any NamespaceCosts allocation
		// entries (a namespace can exist with zero priced/allocated
		// workloads and still be a real namespace).
		nsCount = scan.namespaceCount

		wrIssues = collectWarRoomIssuesWithStore(scan, 0, db, activeCtx)
		// The KPI is the live critical-findings count shared with the sidebar
		// badge and War Room banner. The featured list below may still show
		// retained open node incidents.
		criticalCount = countCriticalIssues(scan)
		for _, w := range wrIssues {
			if w.Severity == "critical" {
				if len(featuredIssues) < 4 {
					featuredIssues = append(featuredIssues, w)
				}
			}
		}
		// If no critical, feature up to 4 highest-severity warnings
		if len(featuredIssues) == 0 && len(wrIssues) > 0 {
			limit := 4
			if len(wrIssues) < limit {
				limit = len(wrIssues)
			}
			featuredIssues = wrIssues[:limit]
		}

		if scan.report != nil {
			monthlyCost = scan.report.TotalMonthlyCost
			costCoverage = scan.report.PricingCoverage
			savings = scan.report.TotalSavingsPotential.Best
			clusterName = scan.report.ClusterName
			nodePoolCount = len(scan.report.NodePoolCosts)

			// Aggregate CPU/Mem utilization across pools
			var totalCPU, usedCPU, totalMem, usedMem float64
			for _, p := range scan.report.NodePoolCosts {
				if p.PricingAvailable {
					costAvailable = true
				}
				totalCPU += p.TotalCPUCapacity
				usedCPU += p.CPURequested
				totalMem += p.TotalMemoryCapacity
				usedMem += p.MemoryRequested
			}
			hasRequests = totalCPU > 0 && totalMem > 0
			if totalCPU > 0 {
				cpuUtil = int((usedCPU / totalCPU) * 100)
			}
			if totalMem > 0 {
				memUtil = int((usedMem / totalMem) * 100)
			}
		}

		if scan.secAudit != nil {
			podCount = scan.secAudit.TotalPodsAudited
			privilegedContainers = scan.secAudit.Risks.PrivilegedContainers
			runningAsRoot = scan.secAudit.Risks.RunningAsRoot
		}

		if scan.netAudit != nil {
			unprotectedNamespaces = scan.netAudit.HighRiskNamespaces
		}

		if scan.cisResult != nil {
			securityScore = scan.cisResult.Score
			secFailed = scan.cisResult.FailedChecks
		}

		if scan.wasteAudit != nil {
			// Resource Efficiency semantics: operational findings stay in War Room.
			reviewResources, reviewFindings = reviewTotals(analyzer.BuildWastePresentation(scan.wasteAudit))
		}
	}
	// NodeOptimizationAvailable reflects whether the scan actually produced
	// real recommendation contract data (see legacy_analysis.go), not a stub
	// or placeholder — the overview card only claims availability when true.
	nodeOptimizationAvailable := scan != nil && len(scan.nodeOptimization) > 0

	// provenCount/aggregateSavings only read the already-computed Status and
	// SavingsProjection fields produced during the scan (see
	// BuildNodeOptimizationRecommendations and
	// BuildNodeOptimizationSavingsProjections) — this never re-derives
	// simulation feasibility or pricing itself. The aggregate is shown only
	// when every proven pool's savings projection is Available; otherwise no
	// aggregate figure is shown at all, so a partially priced fleet never
	// implies a partial (and therefore misleading) total.
	var provenCount int
	var aggregateSavings float64
	allProvenPriced := true
	if scan != nil {
		for i, rec := range scan.nodeOptimization {
			if rec.Status != analyzer.NodeOptimizationRecommendationSimulationPassed {
				continue
			}
			provenCount++
			if i < len(scan.nodeOptimizationSavings) && scan.nodeOptimizationSavings[i].Available &&
				scan.nodeOptimizationSavings[i].EstimatedMonthlySavings != nil {
				aggregateSavings += *scan.nodeOptimizationSavings[i].EstimatedMonthlySavings
			} else {
				allProvenPriced = false
			}
		}
	}
	hasAggregateSavings := provenCount > 0 && allProvenPriced
	incidentScore, incidentScoreColor, incidentScoreLabel := calcIncidentScore(scan)
	_ = secFailed // reserved for future use

	topIssues := buildTopIssues(scan, wrIssues, activeCtx)
	annotateQueue(topIssues, wrIssues, nil)

	var trend *store.OverviewTrend
	var scoreboard *store.MemoryScoreboard
	var recentEvents []changeLine
	var activityAvailable bool
	var changesSinceLastView []changeLine
	if db != nil {
		if t, err := db.GetOverviewTrend(activeCtx); err == nil {
			trend = t
		}
		if sb, err := db.GetMemoryScoreboard(activeCtx); err == nil {
			scoreboard = sb
		}
		if events, err := db.GetRecentEvents(activeCtx, time.Now().Add(-recentEventsWindow), recentEventsLimit); err == nil {
			activityAvailable = true
			recentEvents = formatChangeLines(events)
		}
		if changes, err := db.GetChangesSince(activeCtx, since, overviewRecentEventsLimit); err == nil {
			changesSinceLastView = formatChangeLines(changes)
		}
		topIssues = enrichTopIssues(topIssues, db, activeCtx, wrIssues)
	}
	// Same topIssues slice Top 5 and the fix-one-thing banner render — one
	// source of truth for "the worst issue" (see buildOverviewVerdict).
	// resolvedSinceCursor reuses changesSinceLastView (already fetched via
	// GetChangesSince above) rather than issuing a second query.
	resolvedSinceCursor := countResolvedSince(changesSinceLastView)
	verdictLine1, verdictLine2 := buildOverviewVerdict(topIssues, resolvedSinceCursor, since)
	lastViewedLabel := humanAge(time.Since(since)) + " ago"

	hasTopIssue, topIssueName, topIssueNS, topIssueTrend, topIssueReopen := deriveTopIssueSummary(topIssues)

	var costDeltaText, incidentScoreDeltaText, securityScoreDeltaText string
	if trend != nil {
		costDeltaText = formatCostDelta(trend.CostDelta, trend.HasHistory)
		incidentScoreDeltaText = formatIntDelta(trend.IncidentScore.Current, trend.IncidentScore.Previous, trend.HasHistory)
		securityScoreDeltaText = formatIntDelta(trend.SecurityScore.Current, trend.SecurityScore.Previous, trend.HasHistory)
	}
	if trend == nil {
		log.Printf("overview: trend is nil")
	} else {
		log.Printf("overview: hasHistory=%v incidentScore current=%d previous=%d text=%q",
			trend.HasHistory, trend.IncidentScore.Current, trend.IncidentScore.Previous, incidentScoreDeltaText)
	}

	q := ""
	if activeCtx != "" {
		q = "?cluster=" + url.QueryEscape(activeCtx)
	}

	var clusters []costClusterLink
	if len(clusterList) > 1 {
		for _, ctx := range clusterList {
			label := displayName(ctx)
			clusters = append(clusters, costClusterLink{
				Href:     "/?" + url.Values{"cluster": {ctx}}.Encode(),
				Label:    label,
				IsActive: ctx == activeCtx,
			})
		}
	}

	var scannedAt int64
	if scan != nil && scan.report != nil && !scan.report.Timestamp.IsZero() {
		scannedAt = scan.report.Timestamp.UnixMilli()
	}
	return overviewPageData{
		ClusterName:                          clusterName,
		ActiveCtx:                            activeCtx,
		ClusterList:                          clusters,
		DashURL:                              "/" + q,
		InfraURL:                             "/infrastructure" + q,
		NSsURL:                               "/namespaces" + q,
		OptURL:                               "/optimizations" + q,
		WrURL:                                "/warroom" + q,
		CostsURL:                             "/costs" + q,
		ScannedAtMS:                          scannedAt,
		Impact:                               overviewImpact(scan, wrIssues),
		ReviewResources:                      reviewResources,
		HasRequests:                          hasRequests,
		HasNetworkAudit:                      scan != nil && scan.netAudit != nil,
		HasPodAudit:                          scan != nil && scan.secAudit != nil,
		HasSecurityScore:                     scan != nil && scan.cisResult != nil,
		HasWasteAudit:                        scan != nil && scan.wasteAudit != nil,
		HasCapacity:                          nodePoolCount > 0,
		ActivityAvailable:                    activityAvailable,
		CriticalCount:                        criticalCount,
		SavingsPotential:                     savings,
		SecurityScore:                        securityScore,
		PrivilegedContainers:                 privilegedContainers,
		NonRootNotExplicitlyEnforced:         runningAsRoot,
		UnprotectedNamespaceCount:            unprotectedNamespaces,
		ReviewFindings:                       reviewFindings,
		NodeOptimizationAvailable:            nodeOptimizationAvailable,
		NodeOptimizationHasProvenCandidate:   provenCount > 0,
		NodeOptimizationProvenCount:          provenCount,
		NodeOptimizationHasAggregateSavings:  hasAggregateSavings,
		NodeOptimizationAggregateSavingsText: formatNodeOptimizationMonthly(aggregateSavings),
		MonthlyCost:                          monthlyCost,
		CostAvailable:                        costAvailable,
		CostCoverage:                         costCoverage,
		TopIssues:                            topIssues,
		HasTopIssue:                          hasTopIssue,
		TopIssueName:                         topIssueName,
		TopIssueNS:                           topIssueNS,
		TopIssueTrend:                        topIssueTrend,
		TopIssueReopen:                       topIssueReopen,
		FeaturedIssues:                       featuredIssues,
		HasFeatured:                          len(featuredIssues) > 0,
		NodePoolCount:                        nodePoolCount,
		PodCount:                             podCount,
		CPUUtilization:                       cpuUtil,
		MemUtilization:                       memUtil,
		UtilizationStatus:                    utilizationStatus(cpuUtil, memUtil),
		NamespaceCount:                       nsCount,
		Version:                              Version,
		DashHref:                             "/" + q,
		CostsHref:                            "/costs" + q,
		InfraHref:                            "/infrastructure" + q,
		NsHref:                               "/namespaces" + q,
		OptHref:                              "/node-optimization" + q,
		WrHref:                               "/warroom" + q,
		IncidentsHref:                        "/incidents" + q,
		SecurityHref:                         "/security" + q,
		WasteHref:                            "/waste" + q,
		DiagnosticsHref:                      "/settings/diagnostics" + q,
		SettingsHref:                         "/settings" + q,
		ActivePage:                           "dashboard",
		Clusters:                             convertToSidebarClusters(clusterList, activeCtx, "/"),
		IncidentScore:                        incidentScore,
		IncidentScoreColor:                   incidentScoreColor,
		IncidentScoreLabel:                   incidentScoreLabel,
		Trend:                                trend,

		CostDeltaText:          costDeltaText,
		IncidentScoreDeltaText: incidentScoreDeltaText,
		SecurityScoreDeltaText: securityScoreDeltaText,

		Scoreboard:   scoreboard,
		RecentEvents: recentEvents,
		VerdictLine1: verdictLine1,
		VerdictLine2: verdictLine2,

		ChangesSinceLastView: changesSinceLastView,
		LastViewedLabel:      lastViewedLabel,

		NamespaceHealthList: buildNamespaceHealth(scan),
		WorkloadHealthGrid:  buildWorkloadHealthGrid(scan),
	}
}

// overviewRecentEventsLimit caps the cursor-scoped "what's changed since
// last visit" feed (GetChangesSince).
const overviewRecentEventsLimit = 15

// recentEventsWindow/recentEventsLimit govern the cluster-wide Recent
// Events feed (GetRecentEvents) — a fixed 7-day lookback independent of
// the opscart_last_viewed cursor, so it reliably shows more/older activity
// than the cursor-scoped ChangesSinceLastView even on a quiet day. Capped
// higher than overviewRecentEventsLimit since a real week of activity
// needs more rows to feel substantive than a single visit's worth of change.
const recentEventsWindow = 7 * 24 * time.Hour
const recentEventsLimit = 20

// formatIntDelta renders the change between two integer metric readings as
// "+N"/"-N" for template display. Returns "" when there's no history to
// compare against or the value hasn't changed, so the template never claims
// a change that didn't happen.
func formatIntDelta(current, previous int, hasHistory bool) string {
	if !hasHistory || current == previous {
		return ""
	}
	if current > previous {
		return fmt.Sprintf("+%d", current-previous)
	}
	return fmt.Sprintf("-%d", previous-current)
}

// formatCostDelta renders a monthly-cost delta as "+$45"/"-$12" for template
// display. Returns "" when there's no history to compare against or the
// cost hasn't changed.
func formatCostDelta(delta float64, hasHistory bool) string {
	if !hasHistory || delta == 0 {
		return ""
	}
	if delta > 0 {
		return fmt.Sprintf("+$%.0f", delta)
	}
	return fmt.Sprintf("-$%.0f", -delta)
}

// countResolvedSince counts changesSinceLastView entries representing a
// Resolved event, for the verdict's "N incidents resolved ..." clause.
// Reuses the changeLine slice buildOverviewData already fetched via
// GetChangesSince — never a second query.
func countResolvedSince(changes []changeLine) int {
	count := 0
	for _, c := range changes {
		if c.EventReason == "Resolved" {
			count++
		}
	}
	return count
}

// sinceCursorPhrase anchors the verdict's resolved-since clause to how old
// the visitor's opscart_last_viewed cursor actually is. "since yesterday"
// only reads honestly when the cursor is roughly a day old — the default
// for a first-time visitor (readLastViewedCursor: now-24h) and for anyone
// who checks back about once a day. A cursor meaningfully more recent
// (checking every few minutes) or older (checking every few weeks) uses
// the always-accurate "since your last visit" instead.
func sinceCursorPhrase(elapsed time.Duration) string {
	if elapsed >= 18*time.Hour && elapsed <= 36*time.Hour {
		return "since yesterday"
	}
	return "since your last visit"
}

// buildOverviewVerdict produces the two-sentence cluster assessment shown
// at the top of the Overview page. line1's priority: accelerating >
// reopened > stable-but-critical > all-clear, built from topIssues[0] —
// the SAME row the "if you only fix one thing today" banner and the Top 5
// list's first entry already show, so there's exactly one source of truth
// for "the worst issue" (previously this ran its own independent
// db.QueryIncidents call and could disagree with what Top 5 displayed).
// line2 is the resolved-since-cursor clause, or "" if nothing resolved.
func buildOverviewVerdict(topIssues []topIssue, resolvedSinceCursor int, cursorSince time.Time) (line1, line2 string) {
	if resolvedSinceCursor > 0 {
		line2 = fmt.Sprintf("%d incident%s resolved %s.",
			resolvedSinceCursor, pluralS(resolvedSinceCursor), sinceCursorPhrase(time.Since(cursorSince)))
	}

	if len(topIssues) == 0 {
		return "No active incidents detected.", line2
	}

	worst := topIssues[0]
	if worst.IsNode {
		firstDetected := worst.FirstDetectedLabel
		if firstDetected == "" {
			firstDetected = "recently"
		}
		return fmt.Sprintf("Cluster needs attention: %s, first detected %s.", worst.Title, firstDetected), line2
	}

	// Aggregated rows (orphaned PVCs, security score, zero-replica
	// workloads) have no single Namespace/Resource/IssueType to build a
	// resource/trend sentence from — fall back to the row's own title,
	// which is always meaningful on its own.
	if worst.Namespace == "" || worst.Resource == "" || worst.IssueType == "" {
		return fmt.Sprintf("Cluster needs attention: %s.", worst.Title), line2
	}

	total := worst.GroupSize
	if total < 1 {
		total = 1
	}
	workloadWord := "workload has an active incident"
	if total > 1 {
		workloadWord = "workloads have active incidents"
	}

	issueLabel := humanizeIssueType(worst.IssueType)

	// unprotected_namespace/idle_namespace incidents store the literal
	// string "namespace" as Resource (there's no pod/deployment involved);
	// the incident's real identifying context is its Namespace.
	resourceLabel := topIssueResourceLabel(worst.Resource, worst.Namespace, worst.IssueType)

	firstDetected := worst.FirstDetectedLabel
	if firstDetected == "" {
		firstDetected = "recently"
	}

	switch {
	case worst.TrendVal == "accelerating":
		line1 = fmt.Sprintf(
			"%d %s. %s has been %s, first detected %s, and its restart rate is accelerating.",
			total, workloadWord, resourceLabel, issueLabel, firstDetected)
	default:
		line1 = fmt.Sprintf(
			"%d %s. %s has been %s, first detected %s.",
			total, workloadWord, resourceLabel, issueLabel, firstDetected)
	}

	return line1, line2
}

func humanizeIssueType(issueType string) string {
	switch issueType {
	case "crash_loop":
		return "crash-looping"
	case "probe_failure":
		return "failing its startup/liveness probe"
	case "image_pull_backoff":
		return "unable to pull its image"
	case "oomkilled":
		return "being OOM-killed"
	case "privileged_container":
		return "running privileged"
	case "unprotected_namespace", "idle_namespace":
		return "flagged"
	default:
		return "failing"
	}
}

// Recent Events feeds: a short human phrase plus the EventReason driving
// its colored dot (reusing the exact Detected/Resolved/Reopened/
// RestartMilestone/SeverityChanged categories and casing the CSS already
// defines for .change-dot — see overview.css).
type changeLine struct {
	event       store.RecentEvent
	Phrase      string
	EventReason string
	OccurredAt  time.Time
}

func (line changeLine) ContextLabel() string {
	label := issueTypeLabel(line.event.IssueType)
	if line.event.Namespace == "" || isNodeIncidentFingerprint(line.event.Fingerprint) {
		return label
	}
	return line.event.Namespace + " · " + label
}

// InvestigationLink uses the same node, namespace and workload targets as War Room.
func (line changeLine) InvestigationLink(cluster string) string {
	e := line.event
	return warRoomIssueURL(warRoomIssue{
		Namespace: e.Namespace, Type: e.IssueType, Resource: e.Resource,
		IsNode: isNodeIncidentFingerprint(e.Fingerprint),
	}, cluster)
}

func formatChangeLine(e store.RecentEvent) changeLine {
	var phrase string
	switch e.EventReason {
	case "Detected":
		phrase = fmt.Sprintf("New: %s", e.Resource)
	case "Resolved":
		phrase = fmt.Sprintf("%s recovered", e.Resource)
	case "Reopened":
		phrase = fmt.Sprintf("%s reopened", e.Resource)
	case "RestartMilestone":
		// Not "...restart rate accelerating" — RecentEvent carries no
		// restart count or trend, so there's nothing to justify a trend
		// judgment. "Milestone reached" is the honest description of what
		// this event actually records (see insertIncidentEvent's
		// RestartMilestone case in pkg/store/sqlite.go).
		phrase = fmt.Sprintf("%s restart milestone reached", e.Resource)
	case "SeverityChanged":
		phrase = fmt.Sprintf("%s severity changed", e.Resource)
	default:
		phrase = e.Resource
	}
	return changeLine{event: e, Phrase: phrase, EventReason: e.EventReason, OccurredAt: e.OccurredAt}
}

// formatChangeLines maps formatChangeLine over a whole feed.
func formatChangeLines(events []store.RecentEvent) []changeLine {
	out := make([]changeLine, 0, len(events))

	// Collapse consecutive RestartMilestone events for the same resource
	// into a single row. A pod crossing several thresholds in a row
	// (10 → 50 → 100 …) is one story, not four — without this, a single
	// noisy workload crowds every other event out of the feed.
	var lastResource, lastReason string
	milestoneRun := 0

	flush := func() {
		if milestoneRun > 1 {
			// Rewrite the most recent milestone row to note the run.
			last := &out[len(out)-1]
			last.Phrase = fmt.Sprintf("%s (%d restart milestones)", last.Phrase, milestoneRun)
		}
		milestoneRun = 0
	}

	for _, e := range events {
		if e.EventReason == "RestartMilestone" && e.Resource == lastResource && lastReason == "RestartMilestone" &&
			e.Fingerprint == out[len(out)-1].event.Fingerprint {
			milestoneRun++
			continue // skip — folded into the row already emitted
		}
		flush()

		out = append(out, formatChangeLine(e))
		lastResource, lastReason = e.Resource, e.EventReason
		if e.EventReason == "RestartMilestone" {
			milestoneRun = 1
		}
	}
	flush()

	return out
}

// ── Namespace Health + Workload Health grid ────────────────────────────────

// namespaceHealth is one row of the Namespace Health panel: how many pods
// in a namespace are healthy vs. total.
type namespaceHealth struct {
	Name  string
	Ready int
	Total int
}

// workloadHealthCell is one cell of the Workload Health grid: a
// Deployment/StatefulSet/DaemonSet colored by whether it currently has an
// active incident (per collectWarRoomIssues) and at what severity.
type workloadHealthCell struct {
	Name     string
	Severity string // "critical" | "high" | "medium" | "" (empty = healthy)
}

// workloadSeverityRank orders workloadHealthCell.Severity values from most
// to least urgent; "" (healthy) always ranks last.
var workloadSeverityRank = map[string]int{"critical": 3, "high": 2, "medium": 1}

// buildNamespaceHealth groups pods by namespace using the same per-namespace
// pod counts already computed for cost allocation (scan.report.NamespaceCosts
// — populated on every scan, no new clientset call), and treats pods the
// waste auditor already flagged as crash-looping/OOMKilled zombies
// (scan.wasteAudit.StalePods) as not-ready. Sorted worst-health first,
// matching the risk-first / pod-count-descending convention used for
// NetworkPolicyAudit.UnprotectedNamespaces.
func buildNamespaceHealth(scan *clusterScan) []namespaceHealth {
	if scan == nil || scan.report == nil {
		return nil
	}

	unhealthyByNS := map[string]int{}
	if scan.wasteAudit != nil {
		for _, pod := range scan.wasteAudit.StalePods {
			if pod.Kind == analyzer.StalePodZombie {
				unhealthyByNS[pod.Namespace]++
			}
		}
	}

	list := make([]namespaceHealth, 0, len(scan.report.NamespaceCosts))
	for _, ns := range scan.report.NamespaceCosts {
		total := ns.PodCount
		unhealthy := unhealthyByNS[ns.Name]
		if unhealthy > total {
			unhealthy = total
		}
		list = append(list, namespaceHealth{Name: ns.Name, Ready: total - unhealthy, Total: total})
	}

	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := namespaceHealthRatio(list[i]), namespaceHealthRatio(list[j])
		if ri != rj {
			return ri < rj // worst health (lowest ready/total) first
		}
		return list[i].Total > list[j].Total
	})
	return list
}

// namespaceHealthRatio returns Ready/Total, treating an empty namespace
// (Total == 0) as perfectly healthy so it sorts after any namespace with
// at least one unhealthy pod.
func namespaceHealthRatio(n namespaceHealth) float64 {
	if n.Total == 0 {
		return 1
	}
	return float64(n.Ready) / float64(n.Total)
}

// buildWorkloadHealthGrid maps every workload the scan currently knows
// about to a severity, by reusing collectWarRoomIssues' output — never a
// second incident query. Workload identity for a pod-level issue is
// resolved with store.OwnerNameFromPod (pure string parsing, matching the
// same owner-name convention used for incident fingerprints, not a new
// clientset call). The workload universe itself comes from scan.AllWorkloads
// — every Deployment/StatefulSet/DaemonSet the scan observed while
// enumerating pods for cost allocation, retained regardless of the
// --breakdown flag — so healthy workloads with no active issue are always
// represented, not just the ones an issue happens to name.
func buildWorkloadHealthGrid(scan *clusterScan) []workloadHealthCell {
	if scan == nil {
		return nil
	}

	type workloadKey struct{ namespace, name string }
	severityOf := map[workloadKey]string{}

	for _, issue := range collectWarRoomIssues(scan, 0) {
		if issue.Namespace == "" || issue.Resource == "" || issue.Resource == "namespace" {
			continue // namespace-level issues (e.g. unprotected_namespace) aren't workloads
		}
		// Confirmed ownership first (scan.PodWorkloads — real
		// OwnerReferences), never a name-pattern guess. Aggregating
		// health by workload means a StatefulSet's replicas must roll up
		// into their one owning StatefulSet — using name matching alone
		// (as this used to) can misattribute an unrelated pod that
		// merely shares a StatefulSet's naming pattern.
		name := store.OwnerNameFromPod(issue.Resource)
		if scan.PodWorkloads != nil {
			if ref, ok := scan.PodWorkloads[issue.Namespace+"/"+issue.Resource]; ok && ref.Kind == "StatefulSet" {
				name = ref.Name
			}
		}
		key := workloadKey{namespace: issue.Namespace, name: name}
		if existing, ok := severityOf[key]; !ok || workloadSeverityRank[issue.Severity] > workloadSeverityRank[existing] {
			severityOf[key] = issue.Severity
		}
	}

	seen := map[workloadKey]bool{}
	var grid []workloadHealthCell

	for _, w := range scan.AllWorkloads {
		key := workloadKey{namespace: w.Namespace, name: w.Name}
		if seen[key] {
			continue
		}
		seen[key] = true
		grid = append(grid, workloadHealthCell{Name: w.Name, Severity: severityOf[key]})
	}

	// Always include workloads implied by an active issue, even when
	// AllWorkloads didn't independently observe them (e.g. a test fixture
	// or a partial scan). This no longer produces orphaned StatefulSet
	// replica cells: any issue resolved to a known StatefulSet above was
	// already re-keyed to the parent before reaching this map.
	for key, sev := range severityOf {
		if seen[key] {
			continue
		}
		seen[key] = true
		grid = append(grid, workloadHealthCell{Name: key.name, Severity: sev})
	}

	sort.SliceStable(grid, func(i, j int) bool {
		si, sj := workloadSeverityRank[grid[i].Severity], workloadSeverityRank[grid[j].Severity]
		if si != sj {
			return si > sj // most severe first
		}
		return grid[i].Name < grid[j].Name
	})
	return grid
}

// investigateURL builds a deep link to the Investigation page for a single
// incident, matching the exact query params handleInvestigationPage reads
// (pod, ns, type, cluster, from). Falls back to "/warroom" when namespace/
// resource/issueType aren't all known — the aggregated rows built later in
// buildTopIssues (orphaned PVCs, security score, zero-replica workloads)
// have no single corresponding incident to deep-link to.
func investigateURL(namespace, resource, issueType, activeCtx string) string {
	if namespace == "" || issueType == "" {
		return "/warroom"
	}
	clusterParam := ""
	if activeCtx != "" {
		clusterParam = "&cluster=" + url.QueryEscape(activeCtx)
	}
	if issueType == "unprotected_namespace" || issueType == "idle_namespace" {
		return fmt.Sprintf("/investigate?ns=%s&type=%s%s&from=warroom",
			url.QueryEscape(namespace), url.QueryEscape(issueType), clusterParam)
	}
	if resource == "" {
		return "/warroom"
	}
	return fmt.Sprintf("/investigate?pod=%s&ns=%s&type=%s%s&from=warroom",
		url.QueryEscape(resource), url.QueryEscape(namespace),
		url.QueryEscape(issueType), clusterParam)
}

func buildTopIssues(scan *clusterScan, wrIssues []warRoomIssue, activeCtx string) []topIssue {
	var issues []topIssue
	scope := ""
	if activeCtx != "" {
		scope = "?cluster=" + url.QueryEscape(activeCtx)
	}

	// Group war room issues by Severity + Type
	type groupKey struct {
		severity string
		issueTyp string
	}
	groups := make(map[groupKey][]warRoomIssue)
	keyOrder := []groupKey{} // preserve insertion order
	for _, wr := range wrIssues {
		k := groupKey{severity: wr.Severity, issueTyp: wr.Type}
		if _, exists := groups[k]; !exists {
			keyOrder = append(keyOrder, k)
		}
		groups[k] = append(groups[k], wr)
	}

	// Severity rank for sorting
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "warning": 2}
	sort.SliceStable(keyOrder, func(i, j int) bool {
		if sevRank[keyOrder[i].severity] != sevRank[keyOrder[j].severity] {
			return sevRank[keyOrder[i].severity] < sevRank[keyOrder[j].severity]
		}
		// Same severity → larger group first
		return len(groups[keyOrder[i]]) > len(groups[keyOrder[j]])
	})

	// Convert grouped war room issues into topIssue rows
	for _, k := range keyOrder {
		if len(issues) >= 5 {
			break
		}
		grp := groups[k]
		distinct := map[string]bool{}
		for _, w := range grp {
			if w.Namespace != "" {
				distinct[w.Namespace] = true
			}
		}
		count := len(grp)
		sevLbl := strings.ToUpper(k.severity)

		title, subtitle, countText, action := formatGroupedIssue(k.issueTyp, k.severity, grp)

		// grp preserves collectWarRoomIssues' severity/restart-sorted
		// order, so grp[0] is this group's highest-priority representative
		// — the natural incident to cross-reference in enrichTopIssues. A
		// group of exactly one pod deep-links straight to that pod's
		// Investigation page; a group of several pods deep-links to the
		// Incidents registry filtered to this issue type instead of
		// arbitrarily picking grp[0]'s pod as "the" incident.
		issueURL := warRoomIssueURL(grp[0], activeCtx)
		buttonLabel := "Fix now →"
		if grp[0].IsNode {
			buttonLabel = "View node health →"
		} else if count > 1 {
			issueURL = fmt.Sprintf("/incidents?cluster=%s&type=%s&status=active",
				url.QueryEscape(activeCtx), url.QueryEscape(k.issueTyp))
			buttonLabel = fmt.Sprintf("View all %d →", count)
		}

		issues = append(issues, topIssue{
			Title:          title,
			Subtitle:       subtitle,
			Action:         action,
			Severity:       k.severity,
			SeverityLbl:    sevLbl,
			CountText:      countText,
			URL:            issueURL,
			ButtonLabel:    buttonLabel,
			GroupSize:      count,
			NamespaceTotal: len(distinct),
			Namespace:      grp[0].Namespace,
			Resource:       grp[0].Resource,
			IssueType:      k.issueTyp,
			IsNode:         grp[0].IsNode,
		})
		if grp[0].IsNode && !grp[0].IncidentFirstSeen.IsZero() {
			issues[len(issues)-1].FirstDetectedLabel = humanAge(time.Since(grp[0].IncidentFirstSeen)) + " ago"
			issues[len(issues)-1].MemoryLine = "First detected " + issues[len(issues)-1].FirstDetectedLabel
		}
	}

	// Waste: orphaned PVCs (single aggregated row)
	if scan != nil && scan.wasteAudit != nil && len(issues) < 5 {
		wa := scan.wasteAudit
		if len(wa.OrphanedPVCs) > 0 {
			cost := fmt.Sprintf("%d findings", len(wa.OrphanedPVCs))
			issues = append(issues, topIssue{
				Title:       fmt.Sprintf("%d PVC state / reference findings", len(wa.OrphanedPVCs)),
				Subtitle:    "Review PVC state, ownership, and data retention; billing is not established",
				Severity:    "medium",
				SeverityLbl: "MEDIUM",
				CountText:   cost,
				URL:         "/waste" + scope,
				GroupSize:   len(wa.OrphanedPVCs),
				ButtonLabel: fmt.Sprintf("View all %d →", len(wa.OrphanedPVCs)),
			})
		}
	}

	// Security score row
	if scan != nil && scan.cisResult != nil && scan.cisResult.Score < 70 && len(issues) < 5 {
		issues = append(issues, topIssue{
			Title:       "Security score below recommended threshold",
			Subtitle:    fmt.Sprintf("%d of %d CIS Pod Security checks failed", scan.cisResult.FailedChecks, scan.cisResult.TotalChecks),
			Severity:    "medium",
			SeverityLbl: "MEDIUM",
			CountText:   fmt.Sprintf("%d/%d failed", scan.cisResult.FailedChecks, scan.cisResult.TotalChecks),
			URL:         "/security" + scope,
			ButtonLabel: "View →",
		})
	}

	// Zero-replica workloads (aggregated)
	if scan != nil && scan.wasteAudit != nil && len(scan.wasteAudit.ZeroReplicaWorkloads) > 0 && len(issues) < 5 {
		count := len(scan.wasteAudit.ZeroReplicaWorkloads)
		issues = append(issues, topIssue{
			Title:       fmt.Sprintf("%d workload%s requesting zero replicas", count, pluralS(count)),
			Subtitle:    "Review whether zero desired replicas is intentional",
			Severity:    "low",
			SeverityLbl: "LOW",
			CountText:   fmt.Sprintf("%d workload%s", count, pluralS(count)),
			URL:         "/waste" + scope,
			ButtonLabel: "View →",
		})
	}

	// Number them
	for i := range issues {
		issues[i].Rank = i + 1
	}
	return issues
}

// formatGroupedIssue produces title/subtitle/count for a grouped batch of issues.
func formatGroupedIssue(issueType, severity string, grp []warRoomIssue) (title, subtitle, countText, action string) {
	count := len(grp)
	// Collect first 3 sample resources for subtitle
	samples := []string{}
	namespaces := map[string]bool{}
	for i, wr := range grp {
		if i < 3 {
			samples = append(samples, wr.Resource)
		}
		namespaces[wr.Namespace] = true
	}
	nsCount := len(namespaces)
	moreThan3 := count - 3

	switch store.CanonicalIssueType(issueType) {
	case "Ready", "DiskPressure", "MemoryPressure", "PIDPressure", "NetworkUnavailable":
		if count == 1 {
			title = fmt.Sprintf("%s on %s", nodeConditionLabel(grp[0]), grp[0].Resource)
			subtitle = grp[0].Message
			if grp[0].NodePool != "" {
				subtitle = grp[0].NodePool + " · " + subtitle
			}
			countText = "1 node"
		} else {
			title = fmt.Sprintf("%d nodes reporting %s", count, issueType)
			subtitle = strings.Join(samples, ", ")
			countText = fmt.Sprintf("%d nodes", count)
		}
		action = fmt.Sprintf("kubectl describe node %s", grp[0].Resource)
	case "crash_loop":
		title = fmt.Sprintf("%d pod%s crash-looping", count, pluralS(count))
		if count == 1 {
			subtitle = fmt.Sprintf("%s in %s", samples[0], grp[0].Namespace)
		} else if moreThan3 > 0 {
			subtitle = fmt.Sprintf("%s, %s, %s + %d more across %d namespace%s",
				samples[0], samples[1], samples[2], moreThan3, nsCount, pluralS(nsCount))
		} else {
			subtitle = fmt.Sprintf("Across %d namespace%s", nsCount, pluralS(nsCount))
		}
		countText = fmt.Sprintf("%d pod%s", count, pluralS(count))
		action = fmt.Sprintf("kubectl logs %s -n %s", samples[0], grp[0].Namespace)
	case store.IssueOOMKilled:
		title = fmt.Sprintf("%d pod%s OOMKilled", count, pluralS(count))
		subtitle = fmt.Sprintf("Out of memory across %d namespace%s", nsCount, pluralS(nsCount))
		countText = fmt.Sprintf("%d pod%s", count, pluralS(count))
	case store.IssueImagePullBackOff:
		title = fmt.Sprintf("%d ImagePullBackOff failure%s", count, pluralS(count))
		subtitle = fmt.Sprintf("Image pull failures across %d namespace%s", nsCount, pluralS(nsCount))
		countText = fmt.Sprintf("%d pod%s", count, pluralS(count))
		action = fmt.Sprintf("kubectl describe pod %s -n %s", samples[0], grp[0].Namespace)
	case "unprotected_namespace":
		title = fmt.Sprintf("%d namespace%s with NetworkPolicy coverage gap%s", count, pluralS(count), pluralS(count))
		if count == 1 {
			subtitle = fmt.Sprintf("NetworkPolicy coverage gap observed in %s", grp[0].Namespace)
		} else {
			nsList := []string{}
			for ns := range namespaces {
				nsList = append(nsList, ns)
				if len(nsList) >= 3 {
					break
				}
			}
			subtitle = fmt.Sprintf("Including %s", strings.Join(nsList, ", "))
		}
		countText = fmt.Sprintf("%d ns", count)
		action = fmt.Sprintf("kubectl get networkpolicies -n %s", grp[0].Namespace)
	default:
		title = fmt.Sprintf("%d %s issue%s", count, humanizeWRType(issueType), pluralS(count))
		subtitle = fmt.Sprintf("Across %d namespace%s", nsCount, pluralS(nsCount))
		countText = fmt.Sprintf("%d item%s", count, pluralS(count))
	}
	return
}

func humanizeWRType(t string) string {
	switch store.CanonicalIssueType(t) {
	case store.IssueCrashLoop:
		return "Pod crash looping"
	case store.IssueOOMKilled:
		return "Pod OOMKilled"
	case store.IssueImagePullBackOff:
		return "Image pull failure"
	case store.IssueUnprotectedNamespace:
		return "Namespace"
	default:
		return t
	}
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// postureOnlyIssueTypes are issue types with no restart-based trajectory —
// static findings rather than something that "accelerates" — so
// buildMemoryLine omits the trend clause for them.
var postureOnlyIssueTypes = map[string]bool{
	"privileged_container":  true,
	"unprotected_namespace": true,
	"idle_namespace":        true,
}

// enrichTopIssues cross-references each topIssue's matching key
// (Namespace+Resource+IssueType, set in buildTopIssues) against the active
// incident registry, filling in FirstDetectedLabel/ReopenCountVal/TrendVal/
// MemoryLine for rows with a match. Rows with no matching key (the
// aggregated orphaned-PVCs/security-score/zero-replica rows) or no
// corresponding active incident are left at their zero values.
func enrichTopIssues(issues []topIssue, db store.Store, cluster string, findings []warRoomIssue) []topIssue {
	if db == nil || len(issues) == 0 {
		return issues
	}
	items, total, err := db.QueryIncidents(store.IncidentFilter{
		Cluster: cluster,
		Status:  "active",
		PerPage: 200,
	})
	if err != nil || len(items) == 0 {
		return issues
	}

	if len(findings) > 0 && total <= len(items) {
		annotateQueue(issues, findings, items)
	}
	type matchKey struct{ namespace, resource, issueType string }
	byKey := make(map[matchKey]store.IncidentSummary, len(items))
	for _, it := range items {
		byKey[matchKey{it.Namespace, it.Resource, it.IssueType}] = it
	}

	for i := range issues {
		if issues[i].Namespace == "" || issues[i].Resource == "" || issues[i].IssueType == "" {
			continue
		}
		match, ok := byKey[matchKey{issues[i].Namespace, issues[i].Resource, issues[i].IssueType}]
		if !ok {
			continue
		}
		issues[i].FirstDetectedLabel = humanAge(time.Since(match.FirstSeen)) + " ago"
		issues[i].ReopenCountVal = match.ReopenCount
		issues[i].TrendVal = match.Trend
		issues[i].MemoryLine = buildMemoryLine(issues[i].FirstDetectedLabel, match.ReopenCount, match.Trend, issues[i].IssueType)
	}
	return issues
}

// buildMemoryLine composes the small muted operational-memory line.
// The trend clause is omitted for postureOnlyIssueTypes, where a
// restart-based trend doesn't apply.
func buildMemoryLine(firstDetectedLabel string, _ int, trend, issueType string) string {
	parts := []string{"First detected " + firstDetectedLabel}
	if trend == "accelerating" && !postureOnlyIssueTypes[issueType] {
		parts = append(parts, "accelerating")
	}
	return strings.Join(parts, " · ")
}

func utilizationStatus(cpuPercent, memoryPercent int) string {
	highest := cpuPercent
	if memoryPercent > highest {
		highest = memoryPercent
	}
	switch {
	case highest >= 90:
		return "Critical"
	case highest >= 80:
		return "High"
	case highest >= 60:
		return "Elevated"
	default:
		return "Nominal"
	}
}

// topIssueResourceLabel mirrors buildOverviewVerdict's resourceLabel
// substitution: unprotected_namespace/idle_namespace incidents store the
// literal string "namespace" as Resource, so the real identifying context
// is the incident's Namespace instead.
func topIssueResourceLabel(resource, namespace, issueType string) string {
	if issueType == "unprotected_namespace" || issueType == "idle_namespace" {
		return namespace
	}
	return resource
}

// deriveTopIssueSummary promotes TopIssues[0] (after enrichTopIssues) into
// the overviewPageData fields the "if you only fix one thing today" banner
// and the Situation Briefing's "Highest Priority" fact use — same data,
// rendered a second time, not a separate computation. Returns the zero
// value for every field when issues is empty.
func deriveTopIssueSummary(issues []topIssue) (has bool, name, namespace, trend string, reopenCount int) {
	if len(issues) == 0 {
		return false, "", "", "", 0
	}
	top := issues[0]
	return true, topIssueResourceLabel(top.Resource, top.Namespace, top.IssueType), top.Namespace, top.TrendVal, top.ReopenCountVal
}

type costClusterLink struct {
	Ctx      string
	Label    string
	Href     string
	IsActive bool
}

var getOverviewTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(
		template.New("overview.html").
			Funcs(template.FuncMap{
				"money":     formatMoney,
				"hasPrefix": strings.HasPrefix,
				"sparkHeight": func(score int) int {
					if score <= 0 {
						return 4
					}
					if score >= 100 {
						return 32
					}
					return 3 + (score * 28 / 100)
				},
				// eventAge renders a RecentEvent/ChangesSinceLastView
				// timestamp the same way incidents.html's firstDetected/
				// lastSeen render IncidentSummary timestamps.
				"eventAge": func(t time.Time) string {
					if t.IsZero() {
						return "—"
					}
					d := time.Since(t)
					switch {
					case d < time.Minute:
						return "just now"
					case d < time.Hour:
						return fmt.Sprintf("%dm ago", int(d.Minutes()))
					case d < 24*time.Hour:
						return fmt.Sprintf("%dh ago", int(d.Hours()))
					case d < 48*time.Hour:
						return "yesterday"
					default:
						return fmt.Sprintf("%d days ago", int(d.Hours()/24))
					}
				},
				// healthColor classifies a namespaceHealth ready/total pair
				// into "ok"/"warn"/"danger" for badge coloring.
				"healthColor": func(ready, total int) string {
					if total == 0 {
						return "ok"
					}
					ratio := float64(ready) / float64(total)
					switch {
					case ratio >= 1:
						return "ok"
					case ratio >= 0.5:
						return "warn"
					default:
						return "danger"
					}
				},
				// limitSlice caps a changeLine feed's DISPLAY length —
				// GetRecentEvents/GetChangesSince already cap what's
				// fetched (overviewRecentEventsLimit); this only trims how
				// many of those rows the page renders.
				"limitSlice": func(items []changeLine, n int) []changeLine {
					if len(items) <= n {
						return items
					}
					return items[:n]
				},
				// limitNamespaceHealth/limitWorkloadHealth cap the two
				// list-based cards in the Cluster/Namespace Health row the
				// same way limitSlice caps the feed cards above. Go's
				// text/template FuncMap dispatches by exact reflected
				// argument type, so limitSlice's []store.RecentEvent
				// signature can't be reused for these — same pattern,
				// separate typed helpers.
				"limitNamespaceHealth": func(items []namespaceHealth, n int) []namespaceHealth {
					if len(items) <= n {
						return items
					}
					return items[:n]
				},
				"limitWorkloadHealth": func(items []workloadHealthCell, n int) []workloadHealthCell {
					if len(items) <= n {
						return items
					}
					return items[:n]
				},
			}).
			ParseFS(templateFS, "templates/base.html", "templates/sidebar.html", "templates/overview.html"),
	)
})

func renderHTML(scan *clusterScan, activeCtx string, clusterList []string, billingSnapshot billing.Snapshot, billingConfigured bool) string {
	// 0, 0: the default cached-billing-rows page (1) at the default page
	// size — this is the pre-rendered page handleDashboard serves for the
	// common, unpaginated request; see billingPaginationParams for the
	// per-request override.
	return renderCostPage(scan, activeCtx, clusterList, billingSnapshot, billingConfigured, 0, 0)
}

func confidenceColorHex(pct int) string {
	if pct < 50 {
		return "#ef4444"
	}
	if pct < 80 {
		return "#f59e0b"
	}
	return "#10b981"
}

func utilColorClass(pct float64) string {
	if pct > 85 {
		return "red"
	}
	if pct > 65 {
		return "yellow"
	}
	return "green"
}

func fmtCostRange(cr models.CostRange) string {
	if cr.Best == 0 {
		return "—"
	}
	return fmt.Sprintf("$%.0f", cr.Best)
}

func warRoomTypeLabel(t string) (iconClass, label string) {
	switch t {
	case "crash_loop":
		return "wri-crash", "CrashLoop"
	case "oomkilled":
		return "wri-oom", "OOMKilled"
	case "image_pull_backoff":
		return "wri-image", "ImagePullBackOff"
	case "privileged_container":
		return "wri-priv", "Privileged"
	case "unprotected_namespace":
		return "wri-netpol", "NetPolicy gap"
	case "orphaned_pvc":
		return "wri-pvc", "Orphaned PVC"
	case "zero_replica":
		return "wri-zero", "Zero Replicas"
	default:
		return "wri-default", t
	}
}

// formatMoney formats a float as comma-grouped integer string.
func formatMoney(amount float64) string {
	// The sign is stripped before grouping and reattached after: the
	// comma-placement loop below indexes from the end of the digit
	// string, and a leading "-" character shifted that indexing by one
	// for negative amounts, inserting a comma immediately after the sign
	// on values like -999 ("-,999" instead of "-999") whenever the digit
	// count was a multiple of 3. Grouping only ever the digits keeps that
	// math correct regardless of sign.
	sign := ""
	if amount < 0 {
		sign = "-"
		amount = -amount
	}
	digits := fmt.Sprintf("%.0f", amount)
	if len(digits) <= 3 {
		return sign + digits
	}
	var result strings.Builder
	for i, c := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			result.WriteByte(',')
		}
		result.WriteRune(c)
	}
	return sign + result.String()
}

// ── Full scan pipeline ────────────────────────────────────────────────────────
//
// The legacy scan's own Kubernetes acquisition (formerly runFullScan here)
// was removed in docs/08 Phase 4E — see legacy_analysis.go's
// runLegacyAnalysis, scan.go's refresh, and each cmd/opscart-dashboard
// *_runtime.go file for where the seven analyzers it used to drive now live.

func providerScopeExclusions(provider analyzer.CloudProvider) []string {
	switch provider {
	case analyzer.CloudProviderAWS:
		return []string{
			"Includes only matched EC2 Linux worker-node On-Demand compute at public USD list prices.",
			"Excludes EKS control-plane charges, EBS volumes and snapshots, load balancers, NAT gateways, data transfer, support charges, and taxes.",
			"Excludes account-specific discounts, Savings Plans, and Reserved Instance commitments. Spot nodes are detected but excluded until Spot pricing is integrated.",
		}
	case analyzer.CloudProviderAzure:
		return []string{
			"Includes matched worker-node VM compute from the Azure Retail Prices API at public/list prices.",
			"Excludes storage, network egress, monitoring, security services, taxes, and negotiated account pricing.",
		}
	case analyzer.CloudProviderMixed:
		return []string{"Each node is priced only by its detected provider; unsupported or disabled provider pricing is excluded from totals."}
	default:
		return []string{"No supported provider evidence was detected, so worker-node pricing is unavailable and no Azure fallback was applied."}
	}
}

func pricingCoverageWarnings(warnings []string, matched, total int) []string {
	result := append([]string(nil), warnings...)
	if matched < total {
		result = append(result, fmt.Sprintf("Estimate includes only %d of %d nodes with resolved pricing.", matched, total))
	}
	return result
}

func kubeClient(ctx string) (*kubernetes.Clientset, error) {
	return kubeClientWithCounters(ctx, nil)
}
