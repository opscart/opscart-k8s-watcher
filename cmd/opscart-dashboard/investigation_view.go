package main

import (
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// Presentation helpers for the Evidence template. They only reshape values
// the handler already set; none of them reads Kubernetes or the store.

// ResourceKind and ResourceName split WorkloadLabel ("Deployment/api",
// "Node/worker-1", "Namespace/payments", "Workload/api" when the owner kind
// is unknown) into the page heading's parts.
func (d investigationPageData) ResourceKind() string {
	kind, _, _ := strings.Cut(d.WorkloadLabel, "/")
	return kind
}

func (d investigationPageData) ResourceName() string {
	if _, name, ok := strings.Cut(d.WorkloadLabel, "/"); ok && name != "" {
		return name
	}
	if d.NodeScoped {
		return d.NodeName
	}
	if d.NamespaceScoped {
		return d.Namespace
	}
	return d.PodName
}

// ScanFreshness reports that the header's freshness is the last successful
// scan rather than this request's live pod read.
func (d investigationPageData) ScanFreshness() bool {
	return d.LiveUnavailable || d.NodeScoped || d.NamespaceScoped
}

// LiveWorkload reports a workload page built from a successful live pod read.
func (d investigationPageData) LiveWorkload() bool {
	return !d.NotFound && !d.LiveUnavailable && !d.NodeScoped && !d.NamespaceScoped
}

// SeverityLabel is the heading badge's severity: the active finding's, or
// else the incident record's last recorded one (SeverityRecorded), or
// "Unknown". A retained page never shows a live severity.
func (d investigationPageData) SeverityLabel() string {
	severity := d.Severity
	if d.LiveUnavailable || severity == "" {
		severity = d.RecordedSeverity
	}
	return severityLabel(severity)
}

// severityLabel is a severity as the heading badge shows it: "Critical", or
// "Unknown" when none is known.
func severityLabel(severity string) string {
	if severity == "" {
		return "Unknown"
	}
	return strings.ToUpper(severity[:1]) + strings.ToLower(severity[1:])
}

// SeverityRecorded reports that SeverityLabel comes from the incident record
// rather than the latest scan.
func (d investigationPageData) SeverityRecorded() bool {
	return (d.LiveUnavailable || d.Severity == "") && d.RecordedSeverity != ""
}

// lastRecordedSeverity is the newest severity the incident timeline records.
func lastRecordedSeverity(timeline []store.IncidentEvent) string {
	for i := len(timeline) - 1; i >= 0; i-- {
		if timeline[i].Severity != "" {
			return timeline[i].Severity
		}
	}
	return ""
}

// SummaryFacts are the focus container's observed facts, which OpsCart
// Intelligence shows when no local rule explains the evidence. With a
// specific headline only the current-state sentence stays; the failure
// evidence block carries the rest.
func (d investigationPageData) SummaryFacts() []string {
	if d.Observation == nil {
		return nil
	}
	facts := d.Observation.Facts()
	if d.FailureEvidence != nil && d.FailureEvidence.Headline != "" && len(facts) > 1 {
		return facts[:1]
	}
	return facts
}

// FailureHeadline is the most specific supported heading for what Kubernetes
// reports about the focus container; "" when there is no observation.
func (d investigationPageData) FailureHeadline() string {
	if d.FailureEvidence != nil && d.FailureEvidence.Headline != "" {
		return d.FailureEvidence.Headline
	}
	if d.Observation != nil {
		return d.Observation.Headline()
	}
	return ""
}

// LogJumpRun is the run of the selected log container that the summary
// offers to load: the one that best investigates its latest failure. It is
// "" when Kubernetes reports no readable run, and the summary offers none.
func (d investigationPageData) LogJumpRun() string {
	for _, c := range d.LogContainers {
		if c.Selected {
			return c.DefaultRun
		}
	}
	return ""
}

// investigationRow is one key/value row of an Evidence panel.
type investigationRow struct{ Key, Value string }

func rowOf(key, value string) investigationRow { return investigationRow{Key: key, Value: value} }

// countLabel groups thousands for any integer the templates show.
func countLabel(v any) string {
	switch n := v.(type) {
	case int:
		return formatCount(n)
	case int32:
		return formatCount(int(n))
	case int64:
		return formatCount(int(n))
	}
	return ""
}
