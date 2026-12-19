package main

import (
	"fmt"
	"hash/fnv"
	"net/url"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// timeLabel renders a stored timestamp as relative text plus an exact UTC
// value for titles and machine-readable <time> elements.
type timeLabel struct{ Rel, UTC, ISO string }

func newTimeLabel(t, now time.Time) timeLabel {
	if t.IsZero() || t.Unix() <= 0 {
		return timeLabel{Rel: "—", UTC: "Not recorded"}
	}
	return timeLabel{
		Rel: humanAge(max(now.Sub(t), 0)) + " ago",
		UTC: t.UTC().Format(incidentTimeFormat), ISO: t.UTC().Format(time.RFC3339),
	}
}

const incidentTimeFormat = "2006-01-02 15:04:05 UTC"

// clusterEvidence is what the latest published scan of one cluster says
// about current findings. Reporting is false for clusters whose data is not
// current; their incidents are retained history only.
type clusterEvidence struct {
	Label     string
	Reporting bool
	State     string
	Reason    string
	LastScan  time.Time
	// live maps each currently observed finding's fingerprint to the
	// resource it is observed on.
	live map[string]string
}

// liveFindings indexes a scan's current findings by incident fingerprint,
// using the same derivations the incident writers use.
func liveFindings(scan *clusterScan) map[string]string {
	live := map[string]string{}
	if scan == nil {
		return live
	}
	for _, is := range collectWarRoomIssues(scan, 0) {
		live[store.WorkloadFingerprintForPod(is.Namespace, is.Resource, is.Type)] = is.Resource
	}
	for _, f := range scan.nodeHealth {
		live[store.Fingerprint("cluster", "Node", f.NodeName, f.ConditionType)] = f.NodeName
	}
	return live
}

// findingView is one incident record ready for display. Each carries its
// own investigation identity: cluster, scope, focus resource and type.
type findingView struct {
	Cluster, ClusterLabel string
	Scope, Namespace      string
	Name                  string // workload, node or namespace name
	Classification        string
	IssueType, Severity   string
	Status, StatusTone    string
	ReopenCount           int
	Restarts              int
	Trend                 string
	FirstSeen, LastSeen   timeLabel
	Focus, FocusNote      string
	FocusState            string // short form of FocusNote for dense rows
	Historical            bool   // cluster not reporting: retained history only
	InvestigateHref       string
	TimelineHref          string
}

func (f findingView) TrendApplies() bool { return store.RestartTrendApplies(f.IssueType) }

func newFindingView(inc store.RegistryIncident, ev clusterEvidence, now time.Time) findingView {
	_, name := store.SplitGroupKey(inc.GroupKey)
	if inc.Scope == store.ScopeNamespace {
		name = inc.Namespace // the stored owner segment is the literal "namespace"
	}
	f := findingView{
		Cluster: inc.Cluster, ClusterLabel: ev.Label, Scope: inc.Scope, Namespace: inc.Namespace,
		Name: name, Classification: issueTypeLabel(inc.IssueType), IssueType: inc.IssueType,
		Severity: inc.Severity, ReopenCount: inc.ReopenCount, Restarts: inc.RestartCount,
		Trend: inc.Trend, FirstSeen: newTimeLabel(inc.FirstSeen, now),
		LastSeen: newTimeLabel(inc.LastSeen, now), Historical: !ev.Reporting,
	}
	f.Status, f.StatusTone = incidentStatus(inc)
	f.Focus, f.FocusNote, f.FocusState = focusEvidence(inc, ev)
	f.InvestigateHref = incidentInvestigateHref(inc)
	// Every registry record is retained history, so its Evidence page has
	// a timeline at this anchor (deleted pods included).
	f.TimelineHref = f.InvestigateHref + "#incident-timeline"
	return f
}

func incidentStatus(inc store.RegistryIncident) (label, tone string) {
	switch {
	case inc.Status == "resolved":
		return "Resolved", "good"
	case inc.ReopenCount > 0:
		return "Reopened", "warn"
	default:
		return "Active", "bad"
	}
}

// focusEvidence names the finding's focus resource, what current evidence
// says about it, and a short form of that. Nothing is claimed for clusters
// not reporting.
func focusEvidence(inc store.RegistryIncident, ev clusterEvidence) (focus, note, state string) {
	switch inc.Scope {
	case store.ScopeNamespace:
		return "Namespace " + inc.Namespace, "Namespace-level finding; no pod is involved.", "No pod"
	case store.ScopeNode:
		focus = "Node " + inc.Resource
	default:
		focus = inc.Resource
	}
	observed, live := ev.live[inc.Fingerprint]
	switch {
	case !ev.Reporting:
		return focus, "Last recorded. The cluster is not reporting, so current state is unknown.", "Current state unknown"
	case live && observed == inc.Resource:
		return focus, "Observed in the latest scan.", "Observed now"
	case live:
		return focus, "Last recorded. The latest scan observes this finding on " + observed + ".", "Now on " + observed
	case inc.Status == "resolved":
		return focus, "Last recorded. It may no longer exist; Evidence reports if it was removed.", "May no longer exist"
	default:
		return focus, "Last recorded. Not observed in the latest scan; open until the resolution delay passes.",
			"Not in latest scan"
	}
}

// incidentInvestigateHref reuses the existing node, namespace and workload
// investigation routes, always naming exactly one cluster.
func incidentInvestigateHref(inc store.RegistryIncident) string {
	v := url.Values{"type": {inc.IssueType}, "cluster": {displayName(inc.Cluster)}, "from": {"incidents"}}
	switch inc.Scope {
	case store.ScopeNode:
		v.Set("node", inc.Resource)
	case store.ScopeNamespace:
		v.Set("ns", inc.Namespace)
	default:
		v.Set("pod", inc.Resource)
		v.Set("ns", inc.Namespace)
	}
	return "/investigate?" + v.Encode()
}

// groupView is one stored identity in the By workload view.
type groupView struct {
	ID                    string
	Cluster, ClusterLabel string
	Scope, KindLabel      string
	Name, Namespace       string
	Count, Open           int
	Recurring             int
	Severity              string
	LastSeen              timeLabel
	Historical            bool
	Expanded              bool
	Findings              []findingView
}

func newGroupView(g store.IncidentGroup, ev clusterEvidence, open string, now time.Time) groupView {
	v := groupView{
		ID: groupDOMID(g.Cluster, g.Scope, g.Key), Cluster: g.Cluster, ClusterLabel: ev.Label,
		Scope: g.Scope, KindLabel: scopeLabel(g.Scope), Name: g.Name, Namespace: g.Namespace,
		Count: g.Count, Open: g.Open, Recurring: g.Recurring, Severity: g.Severity,
		LastSeen: newTimeLabel(g.LastSeen, now), Historical: !ev.Reporting,
	}
	if g.Scope == store.ScopeNamespace {
		v.Name = g.Namespace
	}
	v.Expanded = open != "" && open == v.ID
	for _, inc := range g.Incidents {
		v.Findings = append(v.Findings, newFindingView(inc, ev, now))
	}
	return v
}

func scopeLabel(scope string) string {
	switch scope {
	case store.ScopeNode:
		return "Node"
	case store.ScopeNamespace:
		return "Namespace"
	}
	return "Workload"
}

// groupDOMID is a stable, opaque element id for a group, derived from the
// same identity the store groups by (cluster, resource scope and stored
// identity), never from database row ids.
func groupDOMID(cluster, scope, key string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(cluster + "\x1f" + scope + "\x1f" + key))
	return fmt.Sprintf("g%016x", h.Sum64())
}
