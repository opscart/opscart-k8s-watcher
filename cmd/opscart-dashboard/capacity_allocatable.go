package main

import (
	"fmt"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

// capacityAllocatableText discloses that a pool's nodes report different
// allocatable resources, naming only the resources that differ. It returns ""
// when every node agrees. The values come from Node.Status.Allocatable; the
// Nodes tab keeps the per-node inventory.
func capacityAllocatableText(rec analyzer.NodeOptimizationRecommendation) string {
	allocatable := rec.NodeAllocatable
	if rec.CapacityObservation != nil {
		allocatable = rec.CapacityObservation.NodeAllocatable
	}
	if !allocatable.Varies() {
		return ""
	}
	var parts []string
	if r := allocatable.CPUMilli; r.Min != r.Max {
		parts = append(parts, fmt.Sprintf("CPU %s to %s", formatNodeOptimizationCPU(r.Min), formatNodeOptimizationCPU(r.Max)))
	}
	if r := allocatable.MemoryBytes; r.Min != r.Max {
		parts = append(parts, fmt.Sprintf("memory %s to %s (%s apart)", formatNodeOptimizationMemoryGB(r.Min), formatNodeOptimizationMemoryGB(r.Max), capacityByteSpread(r.Max-r.Min)))
	}
	if r := allocatable.Pods; allocatable.PodsKnown && r.Min != r.Max {
		parts = append(parts, fmt.Sprintf("Pod slots %d to %d", r.Min, r.Max))
	}
	return "Node allocatable differs within this pool: " + strings.Join(parts, "; ") + ". Each node is evaluated with its own allocatable resources."
}

// capacityByteSpread states a small byte difference exactly enough to read;
// GB rounding would hide a difference of a few KiB.
func capacityByteSpread(bytes int64) string {
	switch {
	case bytes < 1<<10:
		return fmt.Sprintf("%d bytes", bytes)
	case bytes < 1<<20:
		return fmt.Sprintf("%.0f KiB", float64(bytes)/(1<<10))
	case bytes < 1<<30:
		return fmt.Sprintf("%.2f MiB", float64(bytes)/(1<<20))
	default:
		return fmt.Sprintf("%.2f GiB", float64(bytes)/(1<<30))
	}
}
