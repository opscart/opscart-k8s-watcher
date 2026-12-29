# Dashboard features

Detailed reference for the OpsCart dashboard. For a short overview see the [README](../README.md).

## Overview

**Cluster Overview** summarizes one cluster:

- **Findings:** critical and high findings, affected workloads and affected namespaces.
- **Requires attention:** the top finding groups, with the reason for the first rank and a link to investigate.
- **Operational memory:** recurring incidents, incidents active over seven days, accelerating restarts and recoveries in the last 24 hours. It uses retained incident history.
- **Recent activity:** recent incident changes with timeline links.

**Fleet overview** lists every configured cluster with its availability and findings.

## Operational triage

**War Room** — Active workload and node incidents in one prioritized view. Workload findings include crash loops, image pull failures, probe failures, and privileged containers. Kubernetes node conditions are also eligible for ranking: `Ready=False/Unknown` is CRITICAL, while `DiskPressure`, `MemoryPressure`, `PIDPressure`, and `NetworkUnavailable` are HIGH.

Colocated workload count is shown as operational context and does not increase node-condition severity. Each finding explains its rank and links to a read-only investigation.

Select **All clusters** to see findings from every reporting cluster in one queue. **Across clusters**, the default, ranks by severity and then lets clusters take turns. **Priority** ranks by severity and restart count across all clusters. The page states how many clusters are reporting. Filters, order, page and page size (10, 25, 50 or 100) stay in the URL. See [Multi-cluster setup](Multi-Cluster.md#all-clusters-war-room).

**Node Health & Workload Placement** — Detects Kubernetes-reported node conditions including `Ready=False/Unknown`, `DiskPressure`, `MemoryPressure`, `PIDPressure`, and `NetworkUnavailable`. OpsCart correlates workloads currently scheduled to an unhealthy node using Kubernetes node placement, helping distinguish several workload symptoms from a shared infrastructure condition.

Placement correlation is evidence of co-location only — it is **not a
claim of causation**. Unscheduled pods without `spec.nodeName` are not
correlated.

**OpsCart Intelligence** — The local diagnosis at the top of a pod-level investigation. It needs no AI provider.

- Opening the page diagnoses scheduling, image, configuration, memory, termination and probe failures from pod state and events. It reads no logs.
- **Analyze logs locally** reads one selected container run, extracts the application failure it reports and combines it with the Kubernetes evidence. It reads the start of the log and, for a longer log, its recent tail (at most three requests, about 2.4 MiB). The panel says which part was read, and the content is discarded after the analysis. It uses the same setting and permission as the log viewer.
- Failures are recognized by structure: exception chains, Python tracebacks, Go panics, JSON or key-value error records and error lines that state a failure. The reason the application reported is sanitized on a best-effort basis, or withheld when it cannot be made safe.
- The panel shows the primary finding, one next check or recommended action, the Kubernetes impact and how to verify recovery. **View supporting evidence** holds further findings, checks and references.
- **Supported finding**, **Partial diagnosis** and **Insufficient evidence** state how far the evidence goes. An application error and a restart in the same run are not presented as cause and effect unless the evidence records it. When no rule applies, the page says that there is no local diagnosis.

Logs with no recognized failure are not evidence of a healthy application.

**Investigation** — Every pod-level incident also includes:
- Current observation: pod phase, container state, last termination, restarts, age and how the incident is tracked
- Incident Timeline: an operational journal — first detected, restart milestones, severity changes, resolved/reoccurred — persisted across pod restarts
- Resources and probes: requests, limits and probes configured on the container
- Container Logs: bounded current/previous logs for one selected container at a time, fetched live and never persisted. Enabled by default in both the Helm chart and the raw manifest, which grant cluster-wide read-only `get` on `pods/log`. To disable it, set Helm `logs.enabled=false`, or in the raw manifest set `OPSCART_LOGS_ENABLED=false` and remove the rule ([how to disable](Upgrade-v1.18.0.md#log-viewing-in-helm-and-the-raw-manifest)).
- Blast Radius: replicas down, sibling pod health, services routing to the workload, ingress exposure, namespace-wide health, and a customer-impact heuristic (internal vs. possible external traffic)
- Recommended Investigation: numbered steps with High / Medium / Low confidence and specific kubectl commands
- Recent Events: every event Kubernetes returned for this pod, the latest four first
- Related Resources: ConfigMaps, Secrets, PVCs referenced by the pod spec

Namespace-level findings (unprotected namespaces, idle namespaces) get their own dedicated view — a sample NetworkPolicy and namespace-scoped remediation steps, not a pod investigation that doesn't apply.

**Node Investigation** — Node-condition incidents have a dedicated investigation view showing node identity, node pool, Kubernetes-reported condition status/reason/message, workload-placement correlation, and the incident timeline.

When a condition resolves, OpsCart preserves the last retained condition and placement evidence while clearly distinguishing it from the current node state. Node investigations provide read-only commands such as `kubectl describe node` and do not expose application Container Logs.

Node/workload relationships are labeled **correlated by node placement — not a claim of causation**.

**Incidents** — The full system of record: every incident this cluster has seen, active and resolved. Group by resource or list by incident, for one cluster or all of them. Search by name, namespace or finding, filter by severity, status and classification, and choose 10, 25, 50 or 100 rows per page. Each record links to its investigation and timeline. Resolved incidents stay visible with recovery time, so you can see what was broken last week — not just what's broken now.

## Operational insights

**Security Posture** — CIS Kubernetes Benchmark scoring, workload-security findings, and per-pod NetworkPolicy selector coverage. NetworkPolicy analysis distinguishes ingress and egress coverage, detects directional default-deny policies, reports partially covered namespaces, and surfaces incomplete API checks rather than presenting an uncertain audit as a pass.

**Resource Hygiene** — Read-only review of resource states and drift evidence from the Kubernetes audit: PVC state and reference review, namespaces with no running Pods, Pod ownership, Service selector review, zero-replica workloads, Job and CronJob retention, ReplicaSet retention, and HPA and Ingress backend evidence. Findings are observations from the scan, not instructions: requested PVC capacity is neither measured idle storage nor confirmed reclaimable capacity, and resource age is time since creation. OpsCart never labels a resource safe to delete. Active Ingress routing and HPA failures are labeled as operational findings and stay in War Room and Incidents. Findings can be filtered, inspected and exported as CSV, XLSX or HTML. The page is served at `/waste`; the older `/optimizations` address redirects there.

**Capacity Simulation** — The third tab of **Nodes**. Tests whether each node pool could run on one fewer node using the pool's resource requests. See [Capacity Simulation](Capacity-Simulation.md).

**Cost analysis** — The dashboard does not present cost, pricing or savings. Provider-aware cost estimates and optional Azure billing remain available through the `opscart-scan` CLI and the documents [Cost Intelligence](07-Cost-Intelligence.md) and [Azure Billing](08-Azure-Billing.md). Existing dashboard API responses keep their fields for compatibility. With pricing disabled, `/refresh` and `/api/overview` (`total_monthly_cost`) and `/api/summary` (`monthly_cost`) return `0` without a pricing-availability flag; `/api/report` reports `Pricing disabled` and per-pool `pricing_available: false`. See the [upgrade notes](Upgrade-v1.18.0.md#legacy-json-pricing-limitations).

## Platform

**Operational Memory** — OpsCart remembers what happened. A lightweight local database tracks cluster snapshots, incident lifecycle (detected → milestones → resolved → reopened) as an append-only event journal, and analysis metadata. Powers incident age, recurrence, the Overview memory counts and the per-incident timeline. Backed by SQLite, persisted on a PVC that survives pod restarts and `helm uninstall`. Configurable retention (90 days by default) keeps the database from growing unbounded.

**Authentication** — Basic auth on by default with no disable path: environment variables, a Kubernetes Secret, or an auto-generated password logged at startup. For teams, front it with oauth2-proxy for Azure AD / Google / GitHub / OIDC — see [First login](Installation.md#first-login).

**Helm Chart** — Full Helm chart with configurable values, PVC-backed persistence, read-only RBAC, and non-root security context. See the [chart README](../helm/opscart-watcher/README.md) for persistence options, minikube notes, and all values.

**Agentless** — Runs as a single container. No sidecars, no DaemonSets, and no node access. Core analysis needs no cloud credentials.
