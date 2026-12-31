package main

import (
	"slices"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

// compareSnapshot is the cluster's latest published snapshot, or nil when
// there is none. Reading it starts no scan and makes no Kubernetes call.
func (srv *server) compareSnapshot(ctx string) *clusterstate.ClusterSnapshot {
	rt := srv.getState(ctx).acquisitionRuntime()
	if rt == nil {
		return nil
	}
	return rt.ClusterState().Latest()
}

// runComparison compares the selection on the latest snapshots. Two
// namespaces of one cluster share one snapshot instance.
func (srv *server) runComparison(s compareSelection) (*compare.Result, containerCounts, error) {
	refCtx, refOK := srv.compareCluster(s.RefCluster)
	tgtCtx, tgtOK := srv.compareCluster(s.TgtCluster)
	if !refOK || !tgtOK {
		return nil, nil, errCompareQuery
	}
	ref := compare.Side{Cluster: refCtx, Namespace: s.RefNamespace, Snapshot: srv.compareSnapshot(refCtx)}
	tgt := compare.Side{Cluster: tgtCtx, Namespace: s.TgtNamespace, Snapshot: ref.Snapshot}
	if tgtCtx != refCtx {
		tgt.Snapshot = srv.compareSnapshot(tgtCtx)
	}
	result, err := compare.Compare(compare.Request{Reference: ref, Target: tgt})
	if err != nil {
		return nil, nil, err
	}
	return result, countContainers(ref, tgt), nil
}

// compareInventory is what a cluster's evidence says about its namespaces.
type compareInventory struct {
	Namespaces []string `json:"namespaces"`
	// Availability is the cluster's state as the dashboard reports it, and
	// Listing that of its namespace inventory.
	Availability string `json:"availability"`
	Listing      string `json:"listing"`
	Note         string `json:"note,omitempty"`
}

// compareNamespaces lists the namespaces the snapshot shows: those of the
// namespace inventory, and those holding a workload, which is all an identity
// that may not list namespaces can show.
func (srv *server) compareNamespaces(ctx string) compareInventory {
	av := srv.getState(ctx).availability(time.Now())
	out := compareInventory{Namespaces: []string{}, Availability: av.State, Listing: string(compare.AvailabilityNoSnapshot)}
	snapshot := srv.compareSnapshot(ctx)
	if snapshot == nil {
		out.Note = "No inventory has been loaded for this cluster."
		if av.Reason != "" {
			out.Note += " " + av.Reason + "."
		}
		return out
	}

	health := snapshot.KindHealth(clusterstate.ResourceNamespaces)
	out.Listing = string(health.Availability)
	if !health.Current() {
		out.Note = "The namespace list is " + availabilityLabel(health.Availability) + " and may be incomplete."
		if reason := failureText(health.Failure); reason != "" {
			out.Note += " " + reason + "."
		}
	}
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out.Namespaces = append(out.Namespaces, name)
		}
	}
	resources := snapshot.Resources()
	if health.HasInventory() {
		for _, ns := range resources.Namespaces {
			add(ns.Name)
		}
	}
	for _, d := range resources.Deployments {
		add(d.Namespace)
	}
	for _, s := range resources.StatefulSets {
		add(s.Namespace)
	}
	for _, d := range resources.DaemonSets {
		add(d.Namespace)
	}
	slices.Sort(out.Namespaces)
	return out
}
