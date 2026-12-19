package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

type capacityPage struct {
	Sidebar                                                                                                 template.HTML
	Cluster, ClusterID, NodesHref, PoolsHref, CapacityHref, Snapshot, Algorithm, Version, Freshness, Filter string
	Generation                                                                                              uint64
	Pools                                                                                                   []capacityPool
	AllScope                                                                                                bool
}
type capacityPool struct {
	ID, PoolID, Name, Label, Tone, Scenario, Tried, Finding, Summary, Candidate, EvidenceHref, ProofScope string
	Feasible, Blocked, Inconclusive, Insufficient, NoCandidate, Budget, Open                              bool
	Assigned                                                                                              int
	CPU, Memory, Slots                                                                                    capacityHeadroom
	Overhead                                                                                              string
	Warnings, Caveats                                                                                     []string
	Reasons                                                                                               []capacityReason
	Candidates                                                                                            []capacityCandidate
	Checks                                                                                                []capacityCheck
	Placements                                                                                            int
	PlacementHref                                                                                         string
	CandidateSummary                                                                                      string
	// CandidateTable renders the opened pool's candidate outcomes from the
	// page's own snapshot, so they never come from a different generation.
	CandidateTable template.HTML
	// RefreshHref reloads the page on the same cluster, tab, pool and
	// filter; it is offered when lazy evidence belongs to a newer snapshot.
	RefreshHref string
	// Lead, LeadDetail, Constraints and Observation explain an
	// insufficient-evidence pool from structured evidence. Observation is
	// resource-only.
	Lead, LeadDetail string
	Constraints      capacityConstraints
	Observation      *capacityObservation
}

func (p capacityPool) Headroom() []capacityHeadroom {
	return []capacityHeadroom{p.CPU, p.Memory, p.Slots}
}

type capacityHeadroom struct {
	Label, Value, Percent string
	HasPercent            bool
}
type capacityReason struct {
	Message, Pod, Node string
	Shortfalls         []capacityShortfall
}
type capacityShortfall struct{ Resource, Requested, Available, Amount, Staying string }
type capacityCandidate struct{ Node, Label, Tone, Explanation, CPU, Memory, Slots string }
type capacityCheck struct{ Label, Outcome, Tone, Icon string }

var capacityTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("capacity_simulation.html").ParseFS(templateFS, "templates/base.html", "templates/capacity_simulation.html"))
})

func (srv *server) serveCapacitySimulation(w http.ResponseWriter, r *http.Request, ctx string, scan *clusterScan, all bool) {
	q := nodesQuery{Cluster: ctx, AllScope: all, Tab: nodesTabCapacity}
	name := displayName(ctx)
	if all {
		name = "All clusters"
	}
	if scan != nil && scan.report != nil && scan.report.ClusterName != "" {
		name = scan.report.ClusterName
	}
	page := capacityPage{Sidebar: srv.nodesSidebar(q, name, countCriticalIssues(scan)), Cluster: name, ClusterID: ctx,
		NodesHref: nodesQuery{Cluster: ctx, AllScope: all, Tab: nodesTabNodes}.Href(),
		PoolsHref: nodesQuery{Cluster: ctx, AllScope: all, Tab: nodesTabPools}.Href(), CapacityHref: q.Href(), AllScope: all}
	filter := r.URL.Query().Get("result")
	switch filter {
	case "feasible", "blocked", "inconclusive", "insufficient_evidence", "no_applicable_candidate":
		page.Filter = filter
	}
	if scan != nil {
		for _, rec := range scan.nodeOptimization {
			if rec.Model.Snapshot.ClusterID != "" && rec.Model.Snapshot.ClusterID != ctx {
				continue
			}
			if page.Algorithm == "" {
				page.Algorithm, page.Version = rec.Model.Algorithm, rec.Model.AlgorithmVersion
				page.Generation = rec.Model.Snapshot.Generation
				if !rec.Model.Snapshot.PublishedAt.IsZero() {
					page.Snapshot = rec.Model.Snapshot.PublishedAt.UTC().Format("2006-01-02 15:04:05 UTC")
					if srv.nodesStale(ctx) {
						page.Freshness = "Snapshot may be stale"
					}
				}
			}
			if page.Filter != "" && string(rec.Classification) != page.Filter {
				continue
			}
			p := buildCapacityPool(rec, ctx)
			p.Open = r.URL.Query().Get("pool_id") == rec.PoolID && rec.PoolID != ""
			if p.Open {
				p.CandidateTable = capacityCandidateTableHTML(&rec)
				refresh := url.Values{"tab": {"capacity"}, "cluster": {ctx}, "pool_id": {rec.PoolID}}
				if page.Filter != "" {
					refresh.Set("result", page.Filter)
				}
				p.RefreshHref = "/infrastructure?" + refresh.Encode() + "#" + p.ID
			}
			page.Pools = append(page.Pools, p)
		}
	}
	var buf bytes.Buffer
	if err := capacityTmpl().Execute(&buf, page); err != nil {
		log.Printf("capacity simulation template: %v", err)
		http.Error(w, "template error", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}

func capacityClassification(c analyzer.NodeOptimizationClassification) (string, string) {
	switch c {
	case analyzer.NodeOptimizationClassificationFeasible:
		return "Feasible", "feasible"
	case analyzer.NodeOptimizationClassificationBlocked:
		return "Blocked", "blocked"
	case analyzer.NodeOptimizationClassificationInconclusive:
		return "Inconclusive", "inconclusive"
	case analyzer.NodeOptimizationClassificationInsufficientEvidence:
		return "Insufficient evidence", "uncertain"
	case analyzer.NodeOptimizationClassificationNoApplicableCandidate:
		return "No candidate", "muted"
	default:
		return "Not evaluated", "muted"
	}
}
func capacityCandidateReason(c analyzer.NodeOptimizationCandidateOutcome) string {
	if !c.Evaluated {
		switch c.NotEvaluatedReason {
		case analyzer.NodeOptimizationNotEvaluatedFeasibleFound:
			return "Stopped after first feasible candidate"
		case analyzer.NodeOptimizationNotEvaluatedBudgetExhausted:
			return "Simulation work budget reached"
		case analyzer.NodeOptimizationNotEvaluatedInsufficientEvidence:
			return "Required scheduling evidence unavailable"
		}
		return "Not evaluated"
	}
	if c.Classification == analyzer.NodeOptimizationClassificationFeasible {
		return "All modeled movable Pods placed"
	}
	if c.ReasonCode != "" {
		return capacityReasonText(c.ReasonCode)
	}
	if c.RawReason != "" {
		return capacityReasonText(c.RawReason)
	}
	if c.Classification == analyzer.NodeOptimizationClassificationInconclusive {
		return "A valid placement was not found; one may still exist"
	}
	return "See pool evidence"
}
func capacityAmount(resource string, n int64) string {
	switch resource {
	case "cpu_milli":
		return formatNodeOptimizationCPU(n)
	case "memory_bytes":
		return formatNodeOptimizationMemoryGB(n)
	default:
		return fmt.Sprintf("%d", n)
	}
}
func buildCapacityPool(rec analyzer.NodeOptimizationRecommendation, ctx string) capacityPool {
	label, tone := capacityClassification(rec.Classification)
	id := rec.PoolID
	if id == "" {
		id = analyzer.NodeOptimizationPoolID(rec.PoolKey)
	}
	digest := sha256.Sum256([]byte(id))
	p := capacityPool{ID: fmt.Sprintf("capacity-%x", digest[:8]), PoolID: id, Name: nodeOptimizationPoolDisplayName(rec.PoolKey), Label: label, Tone: tone,
		Summary: rec.Summary, Candidate: rec.CandidateRemovedNode, Assigned: rec.PodsAssigned, Budget: rec.BudgetExhausted,
		Feasible:     rec.Classification == analyzer.NodeOptimizationClassificationFeasible,
		Blocked:      rec.Classification == analyzer.NodeOptimizationClassificationBlocked,
		Inconclusive: rec.Classification == analyzer.NodeOptimizationClassificationInconclusive,
		Insufficient: rec.Classification == analyzer.NodeOptimizationClassificationInsufficientEvidence,
		NoCandidate:  rec.Classification == analyzer.NodeOptimizationClassificationNoApplicableCandidate,
		Placements:   len(rec.Assignments), Caveats: rec.Caveats}
	if rec.CurrentNodeCount > 1 {
		p.Scenario = fmt.Sprintf("%d → %d nodes", rec.CurrentNodeCount, rec.CurrentNodeCount-1)
	} else if rec.CurrentNodeCount == 1 {
		p.Scenario = "1 node"
	} else {
		p.Scenario = "Unavailable"
	}
	if rec.TotalCandidateCount > 0 {
		p.Tried = fmt.Sprintf("%d of %d", rec.EvaluatedCandidateCount, rec.TotalCandidateCount)
	} else {
		p.Tried = "—"
	}
	p.ProofScope = "Candidate-specific result"
	if rec.ProofScope == analyzer.NodeOptimizationProofScopeAllCandidates {
		p.ProofScope = "Proof covers every candidate in this pool"
	}
	switch {
	case p.Feasible:
		p.Finding = fmt.Sprintf("%d modeled movable Pods placed", rec.PodsAssigned)
	case p.Blocked && len(rec.Blockers) > 0:
		p.Finding = capacityReasonFinding(rec.Blockers[0])
	case p.Inconclusive && p.Budget:
		p.Finding = "Simulation work budget reached"
	case p.Inconclusive:
		p.Finding = "Placement search did not prove a fit or blocker"
	case p.Insufficient && rec.Constraints.AffectedPodCount > 0:
		p.Finding = countNoun(rec.Constraints.AffectedPodCount, "Pod with constraints OpsCart cannot fully evaluate", "Pods with constraints OpsCart cannot fully evaluate")
	case p.Insufficient:
		p.Finding = "Required scheduling evidence unavailable"
	case p.NoCandidate:
		p.Finding = "No N−1 candidate"
	}
	query := url.Values{"cluster": {ctx}, "pool_id": {id}}
	p.EvidenceHref = "/node-optimization/evidence?" + query.Encode()
	query.Set("generation", strconv.FormatUint(rec.Model.Snapshot.Generation, 10))
	p.PlacementHref = "/infrastructure/capacity-placements?" + query.Encode()
	for _, warning := range rec.ConfigurationWarnings {
		p.Warnings = append(p.Warnings, "Configuration warning: "+warning+".")
	}
	if rec.Disclosure.CandidateUnavailable {
		p.Warnings = append(p.Warnings, "The simulated removal candidate is already unavailable or does not accept new Pods. This does not show that a healthy node can be removed.")
	}
	if len(rec.Disclosure.StaticPods) > 0 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("The removal candidate has %d static Pods that would not be rescheduled: %s", len(rec.Disclosure.StaticPods), strings.Join(rec.Disclosure.StaticPods, ", ")))
	}
	if len(rec.Disclosure.UnavailableRetainedNodes) > 0 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%d retained nodes are excluded from usable capacity: %s", len(rec.Disclosure.UnavailableRetainedNodes), strings.Join(rec.Disclosure.UnavailableRetainedNodes, ", ")))
	}
	if rec.Disclosure.RetainedNodesWithoutEligibleWorkload > 0 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("%d retained nodes have no eligible modeled workload and are excluded from usable capacity.", rec.Disclosure.RetainedNodesWithoutEligibleWorkload))
	}
	if p.Feasible {
		p.CPU = capacityHeadroomView("CPU", rec.CPUHeadroomMilli, rec.RetainedCPUCapacityMilli, "cpu_milli")
		p.Memory = capacityHeadroomView("Memory", rec.MemoryHeadroomBytes, rec.RetainedMemoryCapacityBytes, "memory_bytes")
		if rec.PodSlotHeadroom != nil {
			p.Slots = capacityHeadroomView("Pod slots", *rec.PodSlotHeadroom, rec.RetainedPodCapacity, "pods")
		}
		if rec.FixedOverhead.Known {
			p.Overhead = fmt.Sprintf("Fixed overhead on retained nodes: %d DaemonSet Pod slots and %d static Pod slots; %s CPU, %s memory total.", rec.FixedOverhead.DaemonSetPodSlots, rec.FixedOverhead.StaticPodCount, formatNodeOptimizationCPU(rec.FixedOverhead.TotalCPUMilli), formatNodeOptimizationMemoryGB(rec.FixedOverhead.TotalMemoryBytes))
		}
	}
	if p.Insufficient {
		p.Lead = capacityConstraintLead(rec.Constraints)
		if p.Lead != "" {
			p.LeadDetail = "Placement feasibility remains unknown."
			if rec.CapacityObservation != nil {
				p.LeadDetail = "Resource capacity observations are available. Placement feasibility remains unknown."
			}
		}
		p.Constraints = buildCapacityConstraints(rec.Constraints)
		p.Observation = buildCapacityObservation(rec.CapacityObservation)
	}
	summarized := capacityConstraintBlockerCodes(rec.Constraints)
	for _, b := range rec.Blockers {
		if _, grouped := summarized[b.Code]; grouped {
			continue
		}
		row := capacityReason{Message: b.Message, Pod: b.Pod, Node: b.Node}
		for _, s := range b.Shortfalls {
			row.Shortfalls = append(row.Shortfalls, capacityShortfall{Resource: s.Resource, Requested: capacityAmount(s.Resource, s.Requested), Available: capacityAmount(s.Resource, s.Available), Amount: capacityAmount(s.Resource, s.Amount), Staying: capacityAmount(s.Resource, s.Staying)})
		}
		p.Reasons = append(p.Reasons, row)
	}
	for _, c := range rec.CandidateOutcomes {
		l, t := capacityClassification(c.Classification)
		p.Candidates = append(p.Candidates, capacityCandidate{Node: c.Node, Label: l, Tone: t, Explanation: capacityCandidateReason(c)})
	}
	if len(p.Candidates) > 0 {
		counts := make(map[string]int)
		for _, candidate := range p.Candidates {
			counts[candidate.Label]++
		}
		var parts []string
		for _, label := range []string{"Feasible", "Blocked", "Inconclusive", "Insufficient evidence", "Not evaluated"} {
			if count := counts[label]; count > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", count, strings.ToLower(label)))
			}
		}
		p.CandidateSummary = strings.Join(parts, " · ")
	}
	for _, c := range rec.CheckResults {
		l, t := capacityCheckOutcome(c.Outcome)
		if c.Check == analyzer.NodeOptimizationCheckSupportedSemantics {
			l = capacitySemanticsOutcome(c.Outcome, l)
		}
		icon := "·"
		if c.Outcome == analyzer.NodeOptimizationCheckPassed {
			icon = "✓"
		}
		p.Checks = append(p.Checks, capacityCheck{Label: nodeOptimizationCheckLabel(c.Check), Outcome: l, Tone: t, Icon: icon})
	}
	return p
}
func capacityReasonFinding(r analyzer.NodeOptimizationRecommendationReason) string {
	if len(r.Shortfalls) > 0 {
		s := r.Shortfalls[0]
		return fmt.Sprintf("%s short by %s", strings.ReplaceAll(s.Resource, "_", " "), capacityAmount(s.Resource, s.Amount))
	}
	if r.Code != "" {
		return capacityReasonText(r.Code)
	}
	return "See blocking evidence"
}
func capacityHeadroomView(label string, remaining, capacity int64, resource string) capacityHeadroom {
	h := capacityHeadroom{Label: label, Value: "Unavailable"}
	if capacity > 0 && remaining >= 0 {
		h.Value = capacityAmount(resource, remaining)
		h.HasPercent = true
		h.Percent = fmt.Sprintf("%.0f", 100*float64(remaining)/float64(capacity))
	}
	return h
}
func capacityCheckOutcome(o analyzer.NodeOptimizationCheckOutcome) (string, string) {
	switch o {
	case analyzer.NodeOptimizationCheckPassed:
		return "Passed", "feasible"
	case analyzer.NodeOptimizationCheckBlocked:
		return "Blocked", "blocked"
	case analyzer.NodeOptimizationCheckUnsupported:
		return "Unsupported", "uncertain"
	case analyzer.NodeOptimizationCheckInsufficientEvidence:
		return "Insufficient evidence", "uncertain"
	default:
		return "Not evaluated", "muted"
	}
}

// capacitySemanticsOutcome words the scheduling-constraints check: it
// reports whether every constraint the pool's Pods use is modeled.
func capacitySemanticsOutcome(o analyzer.NodeOptimizationCheckOutcome, fallback string) string {
	switch o {
	case analyzer.NodeOptimizationCheckPassed:
		return "Fully supported"
	case analyzer.NodeOptimizationCheckUnsupported:
		return "Partially supported"
	default:
		return fallback
	}
}

// capacityReasonTexts words the analyzer's stable reason codes for operators.
var capacityReasonTexts = map[string]string{
	"insufficient_cpu":                            "Not enough CPU on the remaining nodes",
	"insufficient_memory":                         "Not enough memory on the remaining nodes",
	"insufficient_pod_slots":                      "Not enough Pod slots on the remaining nodes",
	"pod_exceeds_node_capacity":                   "A Pod is larger than any node it may use",
	"no_eligible_destination":                     "A Pod has no eligible destination",
	"topology_spread_conflict":                    "Topology spread could not be satisfied in the modeled placement",
	"required_pod_affinity_unsatisfied":           "Required Pod affinity could not be satisfied in the modeled placement",
	"required_pod_anti_affinity_conflict":         "Required Pod anti-affinity could not be satisfied in the modeled placement",
	"host_port_conflict":                          "Host ports conflicted in the modeled placement",
	"simulation_inconclusive":                     "A valid placement was not found; one may still exist",
	analyzer.NodeOptimizationBudgetExceededReason: "Simulation work budget reached",
}

func capacityReasonText(code string) string {
	if text, ok := capacityReasonTexts[code]; ok {
		return text
	}
	return strings.ReplaceAll(code, "_", " ")
}
