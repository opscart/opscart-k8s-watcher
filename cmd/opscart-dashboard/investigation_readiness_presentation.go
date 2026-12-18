package main

import (
	"slices"
	"time"
)

// readinessPresentation is the only serializable form of a readiness run.
// It is an allowlist: fixed codes, HTTP statuses, counts, durations and
// times. It never carries a cluster, namespace, pod or container name, a UID
// or container ID, an evidence or run ID, log text or an error string.
type readinessPresentation struct {
	Stop        string `json:"stop"`
	PlannerStop string `json:"planner_stop,omitempty"`
	Mismatch    string `json:"mismatch,omitempty"`
	Read        string `json:"read,omitempty"`
	Discarded   bool   `json:"discarded"`
	Reassessed  bool   `json:"reassessed"`
	// NextCheck is the latest assessment's proposal. Only a current log read
	// proposed by the first assessment is ever executed, and Read reports
	// what became of it; every other proposal is advice.
	NextCheck    string                 `json:"next_check,omitempty"`
	Observations []presentedObservation `json:"observations"`
	Gaps         []string               `json:"gaps"`
	Unsupported  int                    `json:"unsupported_signals,omitempty"`
	Late         int                    `json:"late_signals,omitempty"`
	Omitted      int                    `json:"omitted_records,omitempty"`
	// Partial is set when an accepted read was truncated at its byte limit
	// or left records or signals out.
	Partial     bool              `json:"partial_coverage"`
	Coverage    presentedCoverage `json:"coverage"`
	Usage       readinessUsage    `json:"usage"`
	ObservedAt  *time.Time        `json:"observed_at,omitempty"`
	AttemptedAt *time.Time        `json:"attempted_at,omitempty"`
	CollectedAt *time.Time        `json:"collected_at,omitempty"`
}

type presentedObservation struct {
	Code     string  `json:"code"`
	Source   string  `json:"source"`
	Strength string  `json:"strength"`
	Status   int     `json:"status,omitempty"`
	Interval float64 `json:"interval_seconds,omitempty"`
}

// presentedCoverage keeps what the adapter excluded or could not see. Pod
// counts are this pod's excluded probe events. Cluster counts are
// cluster-wide and are not evidence about this pod.
type presentedCoverage struct {
	PodLiveness           int `json:"pod_liveness_events"`
	PodStartup            int `json:"pod_startup_events"`
	PodOtherUnhealthy     int `json:"pod_other_unhealthy_events"`
	PodMalformedPath      int `json:"pod_malformed_path_events"`
	PodNonApplication     int `json:"pod_non_application_events"`
	PodProbesDropped      int `json:"pod_probes_dropped"`
	ClusterUnjoinedEvents int `json:"cluster_unjoined_events"`
	ClusterPodsDropped    int `json:"cluster_pods_dropped"`
}

func (r readinessRun) presentation() readinessPresentation {
	out := readinessPresentation{Stop: string(r.stop), Mismatch: string(r.mismatch),
		Read: string(r.outcome), Discarded: r.discarded, Reassessed: r.final != nil,
		Unsupported: r.unsupported, Late: r.late, Omitted: r.omitted,
		Partial: !r.discarded && (r.outcome == collectTruncated || r.omitted > 0 || r.late > 0),
		Usage:   r.usage, Observations: []presentedObservation{},
		Gaps: []string{}, ObservedAt: knownTime(r.observedAt),
		AttemptedAt: knownTime(r.attemptedAt), CollectedAt: knownTime(r.collectedAt)}
	e := r.report.excluded
	out.Coverage = presentedCoverage{PodLiveness: e.liveness, PodStartup: e.startup,
		PodOtherUnhealthy: e.otherUnhealthy, PodMalformedPath: e.malformedPath,
		PodNonApplication: e.nonApplication, PodProbesDropped: e.probesDropped,
		ClusterUnjoinedEvents: r.report.unjoinedEvents, ClusterPodsDropped: r.report.podsDropped}
	a := r.initial
	if r.final != nil {
		a = *r.final
	}
	if a.AssessedAt.IsZero() {
		return out // the planner did not run
	}
	out.PlannerStop = string(a.Stop)
	if a.Next != nil {
		out.NextCheck = string(a.Next.Check)
	}
	for _, o := range a.Observations {
		out.Observations = append(out.Observations, presentedObservation{Code: string(o.Code),
			Source: string(o.Source), Strength: string(o.Strength), Status: o.Status,
			Interval: o.Interval.Seconds()})
	}
	for _, g := range a.Gaps {
		out.Gaps = append(out.Gaps, string(g.Code))
	}
	slices.Sort(out.Gaps)
	out.Gaps = slices.Compact(out.Gaps)
	return out
}

func knownTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
