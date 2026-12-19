package main

import (
	"fmt"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

// This file projects a pool's structured constraint evidence and its
// resource-only capacity observation for the Capacity Simulation tab. It
// reads only analyzer fields and never parses analyzer messages.

type capacityConstraints struct {
	Counts      string
	Groups      []capacityConstraintGroup
	OmittedNote string
}

type capacityConstraintGroup struct {
	Constraint, Category, Source, AccessMode string
	Pods, Claims, Volumes                    int
	Examples                                 []analyzer.NodeOptimizationConstraintExample
	OmittedExamples                          int
}

type capacityObservation struct {
	Nodes    string
	Rows     []capacityObservationRow
	Omitted  []string
	Overhead string
}

type capacityObservationRow struct{ Metric, Requested, Usable, Tightest string }

// capacityConstraintLead is the concise explanation of an insufficient-
// evidence pool whose simulation was prevented by grouped constraints.
func capacityConstraintLead(evidence analyzer.NodeOptimizationConstraintEvidence) string {
	if evidence.AffectedPodCount == 0 {
		return ""
	}
	subject := countNoun(evidence.AffectedPodCount, "Pod uses", "Pods use")
	return fmt.Sprintf("%s storage or scheduling constraints that the simulation does not model or lacks evidence for, so no placement was attempted for this pool.", subject)
}

func buildCapacityConstraints(evidence analyzer.NodeOptimizationConstraintEvidence) capacityConstraints {
	view := capacityConstraints{}
	if evidence.AffectedPodCount == 0 {
		return view
	}
	view.Counts = fmt.Sprintf("Affected: %s, %s, %s, in %s.",
		countNoun(evidence.AffectedPodCount, "Pod", "Pods"),
		countNoun(evidence.ClaimCount, "PVC", "PVCs"),
		countNoun(evidence.VolumeCount, "PV", "PVs"),
		countNoun(len(evidence.Groups)+evidence.OmittedGroupCount, "constraint group", "constraint groups"))
	for _, group := range evidence.Groups {
		category := "Scheduling"
		if group.Category == analyzer.NodeOptimizationConstraintStorage {
			category = "Storage"
		}
		view.Groups = append(view.Groups, capacityConstraintGroup{
			Constraint: group.Constraint, Category: category, Source: group.StorageSource, AccessMode: group.AccessMode,
			Pods: group.PodCount, Claims: group.ClaimCount, Volumes: group.VolumeCount,
			Examples: group.Examples, OmittedExamples: group.OmittedExampleCount,
		})
	}
	omittedPods := evidence.OmittedGroupPodCount + evidence.UntrackedPodCount
	switch {
	case evidence.UntrackedPodCount > 0:
		view.OmittedNote = fmt.Sprintf("%s in further constraint groups are counted but not listed.", countNoun(omittedPods, "Pod", "Pods"))
	case evidence.OmittedGroupCount > 0:
		view.OmittedNote = fmt.Sprintf("%s covering %s are counted but not listed.", countNoun(evidence.OmittedGroupCount, "more constraint group", "more constraint groups"), countNoun(omittedPods, "Pod", "Pods"))
	}
	return view
}

// capacityConstraintBlockerCodes are the recommendation codes of the
// warnings that summarize grouped constraints; the grouped table replaces
// them in the rendered evidence.
func capacityConstraintBlockerCodes(evidence analyzer.NodeOptimizationConstraintEvidence) map[string]struct{} {
	codes := make(map[string]struct{})
	if evidence.AffectedPodCount == 0 {
		return codes
	}
	for _, group := range evidence.Groups {
		codes[group.BlockerCode] = struct{}{}
	}
	if evidence.OmittedGroupPodCount+evidence.UntrackedPodCount > 0 {
		// Omitted groups may carry any code; keep every summary warning.
		return map[string]struct{}{}
	}
	return codes
}

func buildCapacityObservation(observation *analyzer.NodeOptimizationCapacityObservation) *capacityObservation {
	if observation == nil {
		return nil
	}
	view := &capacityObservation{Nodes: fmt.Sprintf("%d of %d nodes accept new Pods", observation.AvailableNodeCount, observation.NodeCount)}
	metrics := []struct {
		label, resource string
		metric          analyzer.NodeOptimizationCapacityMetric
		remaining       func(analyzer.NodeOptimizationCapacityCandidate) int64
	}{
		{"CPU", "cpu_milli", observation.CPU, func(c analyzer.NodeOptimizationCapacityCandidate) int64 { return c.RemainingCPUMilli }},
		{"Memory", "memory_bytes", observation.Memory, func(c analyzer.NodeOptimizationCapacityCandidate) int64 { return c.RemainingMemoryBytes }},
		{"Pod slots", "pods", observation.PodSlots, func(c analyzer.NodeOptimizationCapacityCandidate) int64 { return c.RemainingPodSlots }},
	}
	for _, m := range metrics {
		if !m.metric.Known {
			view.Omitted = append(view.Omitted, fmt.Sprintf("%s is not shown: %s.", m.label, m.metric.OmittedReason))
			continue
		}
		row := capacityObservationRow{Metric: m.label, Requested: capacityAmount(m.resource, m.metric.Requested), Usable: capacityAmount(m.resource, m.metric.Usable), Tightest: "—"}
		if len(observation.Candidates) > 0 {
			tightest := observation.Candidates[0]
			for _, candidate := range observation.Candidates[1:] {
				if m.remaining(candidate) < m.remaining(tightest) {
					tightest = candidate
				}
			}
			row.Tightest = fmt.Sprintf("%s without %s", capacityRemainingText(m.resource, m.remaining(tightest)), tightest.RemovedNode)
		}
		view.Rows = append(view.Rows, row)
	}
	if overhead := observation.FixedOverhead; overhead.Known {
		view.Overhead = fmt.Sprintf("Usable capacity already excludes fixed overhead observed in the pool: %s (%s CPU, %s memory) and %s (%s CPU, %s memory).",
			countNoun(int(overhead.DaemonSetPodCount), "DaemonSet Pod", "DaemonSet Pods"), formatNodeOptimizationCPU(overhead.DaemonSetCPUMilli), formatNodeOptimizationMemoryGB(overhead.DaemonSetMemBytes),
			countNoun(int(overhead.StaticPodCount), "static Pod", "static Pods"), formatNodeOptimizationCPU(overhead.StaticCPUMilli), formatNodeOptimizationMemoryGB(overhead.StaticMemBytes))
	}
	return view
}

// capacityRemainingText states resource-only remaining capacity, or the
// amount by which requests exceed it.
func capacityRemainingText(resource string, remaining int64) string {
	if remaining < 0 {
		return capacityAmount(resource, -remaining) + " short"
	}
	return capacityAmount(resource, remaining) + " left"
}

func countNoun(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
