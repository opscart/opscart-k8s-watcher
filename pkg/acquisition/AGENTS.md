# Acquisition instructions

Adds to the [root AGENTS.md](../../AGENTS.md). Snapshot contracts are in
[pkg/clusterstate/AGENTS.md](../clusterstate/AGENTS.md).

## Ownership and lifecycle

- One `Runtime` per cluster, with its own factories, `ClusterState` and
  cancellation. Nothing in it is shared across clusters.
- Each kind has exactly one informer. Register kinds explicitly; no reflection
  plumbing. Events use a second, filtered factory (Pod Warning events only); do
  not reuse that filter for another kind.
- client-go owns LIST, WATCH, reconnect and relist. Informer resync stays off: it
  would publish generations with no Kubernetes change.
- Event handlers copy the kind's whole cache rather than applying the event.
- This package does not schedule or debounce analysis.

## Required and auxiliary kinds

- Required kinds gate `WaitForSync` and degrade cluster health.
- Auxiliary kinds share the lifecycle but never gate sync or health; their
  failures appear only in their own kind health.

## Availability and recovery

- Informer health alone misses outages: refused re-WATCHes retry silently and
  hung requests report nothing. Keep the contact and watch evidence
  (`liveness.go`, `watch_evidence.go`).
- Availability is per kind and is stamped into the snapshot with the inventory it
  describes. A kind is loaded only when its complete first list reached
  `ClusterState`, including an empty one.
- A successful probe or an accepted WATCH does not prove a kind caught up. Only
  the recovery proof (`recovery_proof.go`) does. Its LIST is used as a target and
  never feeds `ClusterState`.
- Snapshots carry a sanitized failure category, never the raw error.

## API discipline

Do not add LIST, WATCH or probe traffic without a demonstrated need. A healthy,
busy cluster sends no probes, and retries back off with a cap.

## Validation

Changes to handlers, health, recovery or lifecycle are concurrent: run `-race` on
the affected tests, and `-count=20` for new timing or ordering tests. The CI race
job does not cover this package. The full package takes tens of seconds, so use
`-run` for L1.
