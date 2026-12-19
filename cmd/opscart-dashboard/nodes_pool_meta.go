package main

import (
	"fmt"
	"strings"
)

// Operational pool attributes come straight from labels the node already
// carries. A missing label stays "Not reported": nothing is defaulted to
// Regular/User or inferred from a pool name.
const (
	labelInstanceType = "node.kubernetes.io/instance-type"
	labelInstanceBeta = "beta.kubernetes.io/instance-type"
	labelPoolMode     = "kubernetes.azure.com/mode"
)

// capacityLabels maps a provider capacity-type label to the values that mean
// spot capacity. Any other value on a present label is regular capacity.
var capacityLabels = []struct {
	Label string
	Spot  func(string) bool
}{
	{"kubernetes.azure.com/scalesetpriority", func(v string) bool { return strings.EqualFold(v, "spot") }},
	{"eks.amazonaws.com/capacityType", func(v string) bool { return strings.EqualFold(v, "spot") }},
	{"karpenter.sh/capacity-type", func(v string) bool { return strings.EqualFold(v, "spot") }},
	{"cloud.google.com/gke-spot", func(v string) bool { return v == "true" }},
	{"cloud.google.com/gke-preemptible", func(v string) bool { return v == "true" }},
}

func nodeVMSize(labels map[string]string) string {
	if v := labels[labelInstanceType]; v != "" {
		return v
	}
	return orNotReported(labels[labelInstanceBeta])
}

func nodeCapacityClass(labels map[string]string) string {
	for _, c := range capacityLabels {
		if v, ok := labels[c.Label]; ok {
			if c.Spot(v) {
				return "Spot"
			}
			return "Regular"
		}
	}
	return "Not reported"
}

func nodePoolMode(labels map[string]string) string {
	switch strings.ToLower(labels[labelPoolMode]) {
	case "system":
		return "System"
	case "user":
		return "User"
	}
	return "Not reported"
}

// poolAutoscaling reports autoscaler bounds only when the scan carries an
// authoritative maximum for the pool. No code path records a minimum, and
// bounds are never derived from current node counts.
func poolAutoscaling(rows []nodeRow, pool string) string {
	if len(rows) == 0 || rows[0].scan == nil || rows[0].scan.report == nil {
		return "Not reported"
	}
	for _, p := range rows[0].scan.report.NodePoolCosts {
		if p.Name == pool && p.MaxNodeCount > 0 {
			return fmt.Sprintf("Max %d (min not reported)", p.MaxNodeCount)
		}
	}
	return "Not reported"
}
