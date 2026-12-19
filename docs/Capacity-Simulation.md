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
- **Per-node capacity.** Each node is evaluated with its own
  `status.allocatable` CPU, memory and Pod count, read as exact millicores,
  bytes and Pod slots. Nodes of one pool often differ by a few KiB of memory,
  and may differ more; the pool is still simulated, each removal candidate
  gets the capacity of the nodes it actually retains, and the result notes
  the difference. No average, minimum, maximum or representative node and no
  cloud instance-type table is used. A node whose allocatable CPU, memory or
  Pod count is missing or not representable excludes its pool from the
  simulation.
- **Scheduling constraints.** Node readiness and cordon state, allocatable Pod
  limits, node selectors, required node affinity (`In`, `NotIn` and `Exists`;
  a node without the label satisfies `NotIn`), taints and tolerations, hard
  topology spread, required Pod affinity and anti-affinity, host ports, and
  PVC/PV storage topology are evaluated where the snapshot carries the
  evidence. `DoesNotExist`, `Gt`, `Lt` and `matchFields` in required node
  affinity are reported as unsupported. The
  **Scheduling evidence** section of each result lists every check and its
  outcome; unsupported or missing evidence is reported rather than assumed.
- **Bounded search.** Placement is deterministic greedy best-fit-decreasing. The
  first feasible candidate ends the search and total work is bounded.

## Proofs with per-node capacity

A removal is **blocked** only when a proof holds against the nodes that remain:
total requests exceed their combined usable capacity once Pods that could stay
on unusable retained nodes are set aside; a Pod exceeds what every retained
node offers even when empty; or a Pod that must move fits none of its eligible
usable nodes, each with its own capacity and fixed load. A Pod that is too
large for one node may still fit a larger one. When aggregate capacity is
sufficient but placement does not succeed, the result is inconclusive.

Pool discovery is unchanged: nodes are grouped by provider, pool label,
instance type, capacity type, region, operating system and architecture.
Nodes without an instance-type label have no canonical pool and are not
simulated.

## Host ports

Only container ports with a `hostPort` reserve a port on a node; ordinary
container ports and Service ports do not. As in the scheduler, a reservation is
its host port, protocol (TCP when unset) and host IP (`0.0.0.0` when unset); a
`0.0.0.0` reservation conflicts with every address on the same port and
protocol. DaemonSet and static Pods keep their ports on the nodes they stay on,
so a node where one of them holds a conflicting port is not a destination.
Relocated Pods are checked against each other as they are placed. A Pod that
could not be placed because of a port conflict leaves the result inconclusive,
not blocked. Host ports on init containers, the IPv6 address `::`, and host IPs
that are not canonical IP addresses are reported as unsupported, because
scheduler versions treat them differently.

## Storage

Persistent volumes are judged by the volume source recorded on the bound
PersistentVolume, never by StorageClass names or the cluster's default class.
The claim and volume must be bound to each other, and both must declare their
access modes.

| Volume source | Treatment |
|---------------|-----------|
| Azure Files: in-tree `azureFile` (evaluated as `file.csi.azure.com` under CSI migration) or CSI `file.csi.azure.com` | Modeled when claim and volume both offer only ReadWriteMany, the claim's modes are offered by the volume, both use Filesystem mode, and their storage classes match (a static volume needs no class) or the claim's binding is complete. PV node affinity is honoured; zone or region labels on the PV are not modeled. |
| NFS | Modeled as before. |
| Local | Modeled through required PV node affinity. |
| Azure Disk, other CSI drivers, other in-tree sources | Not modeled: the pool reports insufficient evidence. |
| ReadWriteOncePod, ambiguous sources, contradictory binding | Not modeled: the pool reports insufficient evidence. |

Storage classes are resolved as Kubernetes resolves them: the legacy
`volume.beta.kubernetes.io/storage-class` annotation wins over the spec field,
and an absent class is the empty class. Kubernetes compares classes only while
it binds a claim; an existing binding is kept whatever the class names. So an
Azure Files claim whose class differs from its volume's is still modeled when
the binding is complete: both are Bound, the claim names the volume, the
volume's claimRef matches the claim's namespace, name and UID, and the claim
carries `pv.kubernetes.io/bind-completed`. The result then shows the mismatch
as a configuration warning. Without that evidence the mismatch stays a
constraint. The exception applies only to Azure Files, and the class name is
never used to identify the storage driver.

A storage gap affects only the pools of the Pods that mount the volume. Shared
mount availability, network access, credentials and CSINode volume limits are
not in the snapshot; results that place Azure Files Pods say so.

## Reading a result

| Result | Meaning |
|--------|---------|
| Feasible | A modeled arrangement placed every movable Pod on the retained nodes. Kubernetes may choose different destinations. |
| Blocked | The evidence proves that no candidate can fit, for example a Pod-slot shortfall. |
| Inconclusive | No fit and no proof was found, for example because the work budget was reached. A feasible arrangement may still exist. |
| Insufficient evidence | Required scheduling information is missing, inconsistent or unsupported. |
| No candidate | A single-node pool has no N−1 removal candidate. |

An insufficient-evidence pool lists its unmodeled constraints, grouped by
constraint, storage source and access mode, with distinct Pod, PVC and PV counts
and a few examples; long lists are counted rather than shown. Where the evidence
allows, it also shows **resource capacity observations**: requested CPU, memory
and Pod slots against usable capacity, and what each N−1 candidate would leave.
These are resource arithmetic only. They are not a placement result and do not
show that the workloads fit.

Each result shows the snapshot time, generation and algorithm version it was
computed from. Candidate outcomes are rendered with the page from that same
result. Placements load on demand and are tied to its generation; if a newer
simulation has been published since the page loaded, they are not mixed in, and
the page offers a reload that keeps the selected cluster, pool and filter.

## Limitations

- PodDisruptionBudgets are not evaluated.
- Runtime resource consumption is not evaluated.
- Application availability is not verified.
- A feasible result does not establish drain safety, and OpsCart does not
  guarantee that a node can be removed without disruption.
- OpsCart never cordons, drains or deletes nodes.

Older `/node-optimization` links redirect to this tab.
