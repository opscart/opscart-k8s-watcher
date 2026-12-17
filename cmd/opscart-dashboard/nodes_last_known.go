package main

import "time"

// Node inventory from a cluster that is not Reporting is shown, but only as
// last known. Ready and Running values carry a "last known" label. Healthy
// green tones are muted, so an old observation never reads as live health.
// Problem tones stay, because a last-known problem still deserves attention.
// The rules apply to every place a node or pod row is rendered: the
// inventory rows, expanded node details, the per-node pod list and its
// fragments, search results and pagination.

const lastKnownSuffix = " (last known)"

func mutedIfGood(tone string) string {
	if tone == "good" {
		return "muted"
	}
	return tone
}

// lastKnown returns a copy of n marked as last known, with healthy condition
// tones muted. Conditions are copied, so rows shared with other renders are
// never changed.
func (n nodeRow) lastKnown() nodeRow {
	n.LastKnown = true
	conditions := make([]nodeCondition, len(n.Conditions))
	for i, c := range n.Conditions {
		c.Tone = mutedIfGood(c.Tone)
		conditions[i] = c
	}
	n.Conditions = conditions
	return n
}

// lastKnownRows marks every row when stale is set.
func lastKnownRows(rows []nodeRow, stale bool) []nodeRow {
	if !stale {
		return rows
	}
	marked := make([]nodeRow, len(rows))
	for i, n := range rows {
		marked[i] = n.lastKnown()
	}
	return marked
}

// nodesStale reports whether a single cluster's node data must be shown as
// last known: it has a scan but is not Reporting.
func (srv *server) nodesStale(ctx string) bool {
	return srv.getState(ctx).availability(time.Now()).State != availReporting
}
