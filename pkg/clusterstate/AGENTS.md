# Cluster state instructions

Adds to the [root AGENTS.md](../../AGENTS.md). This package is the boundary
between acquisition and analyzers.

## Snapshots

- A published snapshot is never mutated, by this package or a consumer.
- "Immutable" covers the collections, not the Kubernetes objects in them. Objects
  are shared with informer caches and are read-only by contract. Never deep-copy
  them per publication, and never alias a caller's slice.
- Inventory and its availability are stored and copied under one lock, so a
  snapshot describes exactly the inventory it returns. Maps shared with published
  snapshots are replaced, not modified.
- There is one `ClusterState` per cluster, shared with no other.

## Empty and unavailable

An empty or nil collection does not say whether the kind holds nothing or was
never loaded. Kind health does. Only a current inventory is evidence that an
object is missing. Keep the states (pending, unavailable, stale, recovering,
current, not collected) distinct.

## Publication

- Setting the same state again is not a change: no new generation or signal.
- A quiet publication updates a snapshot without triggering analysis, used for
  data no analyzer depends on. So a generation does not identify content.
- The coordinator turns a burst of changes into one analysis, is bounded so it is
  never starved, and runs analyses one at a time.
- Its clock tick neither creates a generation nor calls Kubernetes.

## Validation

`Update` and `Publish` run concurrently: run `-race` on changes to state,
publication or the coordinator. The CI race job does not cover this package.
Changes to the snapshot contract affect analyzers, the dashboard and
`pkg/compare`; at L2 include them.
