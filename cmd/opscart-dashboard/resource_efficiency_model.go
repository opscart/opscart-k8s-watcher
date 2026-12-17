package main

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

const (
	reviewAuditUnavailable = "Audit unavailable"
	evidenceKnown          = "Known"
	evidenceUnknown        = "Unknown"
	evidenceNotApplicable  = "Not applicable"
)

// reviewResource is the shared inventory and report row. Findings retain all
// observations for the same kind, namespace and name in one cluster, in
// canonical order (sortReviewFindings).
type reviewResource struct {
	ID, Token                      string
	Cluster, Kind, Namespace, Name string
	Category, TypeLabel, Owner     string
	FindingLabel, Age, Capacity    string
	Command, CommandNote           string
	AgeDays, CapacityBytes         int64
	AgeKnown, CapacityKnown, Zero  bool
	Findings                       []analyzer.WasteFinding
	evidenceAgeDays                int // age as reported; anchors the recreation guard
}

func (r reviewResource) AgeStatus() string {
	if r.AgeKnown {
		return evidenceKnown
	}
	return evidenceUnknown
}

func (r reviewResource) CapacityStatus() string {
	switch {
	case r.Kind != "PersistentVolumeClaim":
		return evidenceNotApplicable
	case r.CapacityKnown:
		return evidenceKnown
	default:
		return evidenceUnknown
	}
}

type reviewBreakdown struct {
	Label        string
	Count, Width int
}

type reviewModel struct {
	Cluster, Status, Coverage, ScanTime, GeneratedAt string
	ScannedAt                                        time.Time
	Resources                                        []reviewResource
	Categories, Namespaces                           []reviewBreakdown
	Findings, ZeroReplicas, Retention                int
	Storage                                          storageEvidence
	Warnings                                         []analyzer.WasteDetectorWarning
}

func (m reviewModel) EvidenceToken() string { return reviewEvidenceToken(m.ScannedAt) }

// CoverageText states coverage with every incomplete check, for reports.
func (m reviewModel) CoverageText() string {
	if len(m.Warnings) == 0 {
		return m.Coverage
	}
	checks := make([]string, len(m.Warnings))
	for i, w := range m.Warnings {
		checks[i] = w.Category + " check incomplete"
	}
	return m.Coverage + ": " + strings.Join(checks, "; ")
}

func (m reviewModel) CountCategory(category string) int {
	n := 0
	for _, r := range m.Resources {
		if r.Category == category {
			n++
		}
	}
	return n
}

// storageEvidence summarizes requested PVC capacity without ever treating an
// unknown request, or an incomplete check, as zero.
type storageEvidence struct {
	KnownBytes         int64
	Known, Unknown     int
	CoverageIncomplete bool
}

func (s *storageEvidence) add(r reviewResource) {
	switch r.CapacityStatus() {
	case evidenceKnown:
		s.Known++
		s.KnownBytes += r.CapacityBytes
	case evidenceUnknown:
		s.Unknown++
	}
}

func (s storageEvidence) Status() string {
	incomplete := s.Unknown > 0 || s.CoverageIncomplete
	switch {
	case s.Known == 0 && incomplete:
		return evidenceUnknown
	case incomplete:
		return "Partial"
	default:
		return "Complete"
	}
}

func (s storageEvidence) Label() string {
	if s.Status() == evidenceUnknown {
		return evidenceUnknown
	}
	return analyzer.FormatWasteBytes(s.KnownBytes)
}

func (s storageEvidence) Detail() string {
	var parts []string
	if s.Unknown > 0 {
		parts = append(parts, strconv.Itoa(s.Unknown)+" unknown "+reviewPlural(s.Unknown, "request", "requests"))
	}
	if s.CoverageIncomplete {
		parts = append(parts, "check coverage incomplete")
	}
	if len(parts) > 0 {
		return strings.Join(parts, " · ")
	}
	if s.Known == 0 {
		return "No PVC findings"
	}
	return "All requests known"
}

func isReviewFinding(f analyzer.WasteFinding) bool { return f.Group != analyzer.WasteOperational }

// reviewTotals counts Resource Efficiency resources and findings from an
// existing presentation without building the full model.
func reviewTotals(p analyzer.WastePresentation) (resources, findings int) {
	seen := map[string]bool{}
	for _, f := range p.Findings {
		if isReviewFinding(f) {
			findings++
			seen[f.ResourceKey()] = true
		}
	}
	return len(seen), findings
}

func formatReviewTime(t time.Time) string {
	if t.IsZero() {
		return evidenceUnknown
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func buildReviewModel(cluster, context string, audit *analyzer.WasteAudit, status string, generated time.Time) reviewModel {
	m := reviewModel{Cluster: displayName(cluster), Status: status, Coverage: reviewAuditUnavailable,
		ScanTime: evidenceUnknown, GeneratedAt: formatReviewTime(generated)}
	if audit == nil {
		m.Storage.CoverageIncomplete = true
		return m
	}
	p := analyzer.BuildWastePresentation(audit)
	m.ScannedAt, m.ScanTime, m.Coverage, m.Warnings = p.ScannedAt, formatReviewTime(p.ScannedAt), p.Coverage, p.Warnings
	lookups := newReviewLookups(audit)
	index := map[string]int{}
	for _, f := range p.Findings {
		// Operational findings retain their upstream detection and incident history.
		if !isReviewFinding(f) {
			continue
		}
		pos, exists := index[f.ResourceKey()]
		if !exists {
			pos = len(m.Resources)
			index[f.ResourceKey()] = pos
			m.Resources = append(m.Resources, lookups.resource(cluster, context, f))
		}
		r := &m.Resources[pos]
		r.Findings = append(r.Findings, f)
		m.Findings++
		if f.Subtype == "zero-desired" {
			r.Zero = true
			m.ZeroReplicas++
		}
		if f.Group == analyzer.WasteRetention {
			m.Retention++
		}
	}
	m.finish()
	return m
}

// finish fixes canonical finding order, derives per-resource labels and
// tokens, orders the inventory and computes summaries.
func (m *reviewModel) finish() {
	categories, namespaces := map[string]int{}, map[string]int{}
	for i := range m.Resources {
		r := &m.Resources[i]
		sortReviewFindings(r.Findings)
		r.FindingLabel = reviewFindingLabel(r.Findings[0])
		r.evidenceAgeDays = r.Findings[0].AgeDays
		r.Token = reviewSelectionToken(*r)
		m.Storage.add(*r)
		categories[r.Category] += len(r.Findings)
		namespaces[reviewNamespaceLabel(r.Namespace)] += len(r.Findings)
	}
	m.Storage.CoverageIncomplete = len(m.Warnings) > 0
	// Kind, namespace and name are unique within a cluster, so this order is total.
	sort.Slice(m.Resources, func(i, j int) bool {
		a, b := m.Resources[i], m.Resources[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
	m.Categories = reviewCategoryBars(categories)
	m.Namespaces = reviewBars(namespaces)
}

// sortReviewFindings gives one resource's findings an order independent of
// detector order. Finding IDs are unique per resource, so the order is total.
func sortReviewFindings(findings []analyzer.WasteFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.Subtype != b.Subtype {
			return a.Subtype < b.Subtype
		}
		return a.ID < b.ID
	})
}

// reviewLookups indexes detector records that findings do not carry.
type reviewLookups struct {
	owners        map[string]string
	completionAge map[string]bool
	pvcs          map[string]analyzer.OrphanedPVC
}

func newReviewLookups(audit *analyzer.WasteAudit) reviewLookups {
	l := reviewLookups{owners: map[string]string{}, completionAge: map[string]bool{}, pvcs: map[string]analyzer.OrphanedPVC{}}
	for _, rs := range audit.OldReplicaSets {
		l.owners[rs.Namespace+"\x00"+rs.Name] = rs.OwnerDeployment
	}
	for _, job := range audit.StaleJobs {
		if !job.IsCronJob && job.JobStatus == "Completed" && job.CompletionTimeKnown {
			l.completionAge[job.Namespace+"\x00"+job.Name] = true
		}
	}
	for _, pvc := range audit.OrphanedPVCs {
		l.pvcs[pvc.Namespace+"\x00"+pvc.Name] = pvc
	}
	return l
}

func (l reviewLookups) resource(cluster, context string, f analyzer.WasteFinding) reviewResource {
	key := f.Namespace + "\x00" + f.Name
	r := reviewResource{
		ID: reviewResourceID(cluster, f.Kind, f.Namespace, f.Name), Cluster: cluster,
		Kind: f.Kind, Namespace: f.Namespace, Name: f.Name,
		Category: reviewCategory(f), TypeLabel: reviewType(f.Kind),
		Age: reviewDays(f.AgeDays), AgeDays: int64(f.AgeDays), AgeKnown: true, Capacity: "—",
	}
	switch f.Kind {
	case "ReplicaSet":
		r.Owner = l.owners[key]
	case "Job":
		// A completed Job's detector age is completion age, not resource age.
		if l.completionAge[key] {
			r.Age, r.AgeDays, r.AgeKnown = evidenceUnknown, -1, false
		}
	case "PersistentVolumeClaim":
		r.Capacity = evidenceUnknown
		if pvc := l.pvcs[key]; pvc.RequestKnown {
			r.CapacityKnown, r.CapacityBytes = true, pvc.RequestedBytes
			r.Capacity = analyzer.FormatWasteBytes(pvc.RequestedBytes)
		}
	}
	r.Command, r.CommandNote = reviewCommand(context, f)
	return r
}

func reviewCommand(context string, f analyzer.WasteFinding) (command, note string) {
	if context == "" {
		return "", "No kubeconfig context is mapped for this cluster; choose the correct context before inspecting."
	}
	kind := strings.ToLower(f.Kind)
	switch f.Kind {
	case "PersistentVolumeClaim":
		kind = "pvc"
	case "HorizontalPodAutoscaler":
		kind = "hpa"
	}
	command = "kubectl get " + kind + " " + shellQuote(f.Name) + " --context " + shellQuote(context)
	if f.Namespace != "" {
		command += " -n " + shellQuote(f.Namespace)
	}
	return command + " -o yaml", ""
}

func reviewDays(n int) string { return strconv.Itoa(n) + " " + reviewPlural(n, "day", "days") }

func reviewNamespaceLabel(namespace string) string {
	if namespace == "" {
		return "Cluster-scoped"
	}
	return namespace
}

func reviewCategory(f analyzer.WasteFinding) string {
	if f.Kind == "PersistentVolumeClaim" {
		return "Storage"
	}
	if f.Group == analyzer.WasteRetention {
		return "Retention"
	}
	switch f.Kind {
	case "Pod", "Deployment", "StatefulSet", "HorizontalPodAutoscaler":
		return "Workloads"
	default:
		return "Other"
	}
}

func reviewType(kind string) string {
	switch kind {
	case "PersistentVolumeClaim":
		return "PVC"
	case "HorizontalPodAutoscaler":
		return "HPA"
	default:
		return kind
	}
}

func reviewFindingLabel(f analyzer.WasteFinding) string {
	switch f.Subtype {
	case string(analyzer.PVCBoundNoPod):
		return "No current pod reference"
	case string(analyzer.PVCNeverBound):
		return "PVC pending"
	case string(analyzer.PVCReleased):
		return "PVC lost"
	case "zero-desired":
		return "Scaled to zero"
	case "history":
		return "Retention review"
	}
	return f.Category
}

func reviewBars(counts map[string]int) []reviewBreakdown {
	bars := make([]reviewBreakdown, 0, len(counts))
	max := 0
	for label, n := range counts {
		bars = append(bars, reviewBreakdown{Label: label, Count: n})
		if n > max {
			max = n
		}
	}
	sort.Slice(bars, func(i, j int) bool {
		if bars[i].Count != bars[j].Count {
			return bars[i].Count > bars[j].Count
		}
		return bars[i].Label < bars[j].Label
	})
	for i := range bars {
		bars[i].Width = bars[i].Count * 100 / max
	}
	return bars
}

func reviewCategoryBars(counts map[string]int) []reviewBreakdown {
	bars := reviewBars(counts)
	rank := map[string]int{"Storage": 0, "Workloads": 1, "Retention": 2, "Other": 3}
	sort.Slice(bars, func(i, j int) bool { return rank[bars[i].Label] < rank[bars[j].Label] })
	return bars
}
