# Capacity Simulation

Capacity Simulation is the third tab of **Nodes** in the dashboard. It answers one
question for each node pool: *could the pool's workloads fit on one fewer node?*
It is read-only and uses the published cluster snapshot; it makes no Kubernetes
or cloud calls of its own.

## What it models

- **Full-pool consolidation.** For each pool the simulation tests going from N to
  N−1 nodes. Every movable Pod in the pool may be placed again, including Pods
  that run today on nodes that would be retained.
- **Request-based placement.** Placement uses effective CPU and memory requests,
  Pod-slot capacity and the usable capacity of each node. Fixed DaemonSet and
  static Pod overhead is subtracted first. Live utilization is not used.
- **Scheduling constraints.** Node readiness and cordon state, allocatable Pod
  limits, node selectors, required node affinity, taints and tolerations, hard
  topology spread, required Pod affinity and anti-affinity, and PVC/PV storage
  topology are evaluated where the snapshot carries the evidence. The
  **Scheduling evidence** section of each result lists every check and its
  outcome; unsupported or missing evidence is reported rather than assumed.
- **Bounded search.** Placement is deterministic greedy best-fit-decreasing. The
  first feasible candidate ends the search and total work is bounded.

## Reading a result

| Result | Meaning |
|--------|---------|
| Feasible | A modeled arrangement placed every movable Pod on the retained nodes. Kubernetes may choose different destinations. |
| Blocked | The evidence proves that no candidate can fit, for example a Pod-slot shortfall. |
| Inconclusive | No fit and no proof was found, for example because the work budget was reached. A feasible arrangement may still exist. |
| Insufficient evidence | Required scheduling information is missing, inconsistent or unsupported. |
| No candidate | A single-node pool has no N−1 removal candidate. |

Each result shows the snapshot time, generation and algorithm version it was
computed from. Candidate outcomes and placements load on demand and are tied to
that generation; if a newer simulation has been published since the page loaded,
reload the page.

## Limitations

- PodDisruptionBudgets are not evaluated.
- Runtime resource consumption is not evaluated.
- Application availability is not verified.
- A feasible result does not establish drain safety, and OpsCart does not
  guarantee that a node can be removed without disruption.
- OpsCart never cordons, drains or deletes nodes.

Older `/node-optimization` links redirect to this tab.
