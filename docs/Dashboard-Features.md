# Dashboard features

Detailed reference for the OpsCart dashboard. For a short overview see the [README](../README.md).

## Overview

The entry point isn't a KPI grid — it's a written assessment. **Situation Briefing** states what's actually wrong in plain sentences ("fraud-detection has been crash-looping for 7 days and its restart rate is accelerating"), not a wall of gauges. Below it:
- **Operational Memory scoreboard** — total incidents ever seen, resolved, reopened, currently accelerating, longest-running incident, most unstable namespace — numbers only possible because OpsCart remembers, not just observes
- **Top 5 Things To Fix** — ranked by severity and restart rate, each with a memory line (first detected, reopen count, trend) and a direct link to investigate
- **Cluster Health, Namespace Health, and Security Status** at a glance

No competitor in this space — Grafana, Lens, k9s — can produce any of this, because none of them preserve this operational history over time.

## Operational triage

**Incident Score** — A single 0–100 score derived from crash loops, image-pull failures, unhealthy node conditions, security posture, resource-hygiene findings, and NetworkPolicy coverage gaps. Trend arrows and a 7-point sparkline show whether the cluster is getting better or worse.

**War Room** — Active workload and node incidents in one prioritized view. Workload findings include crash loops, image pull failures, probe failures, and privileged containers. Kubernetes node conditions are also eligible for ranking: `Ready=False/Unknown` is CRITICAL, while `DiskPressure`, `MemoryPressure`, `PIDPressure`, and `NetworkUnavailable` are HIGH.

Colocated workload count is shown as operational context and does not increase node-condition severity. Each card provides evidence and a read-only investigation path.

**Node Health & Workload Placement** — Detects Kubernetes-reported node conditions including `Ready=False/Unknown`, `DiskPressure`, `MemoryPressure`, `PIDPressure`, and `NetworkUnavailable`. OpsCart correlates workloads currently scheduled to an unhealthy node using Kubernetes node placement, helping distinguish several workload symptoms from a shared infrastructure condition.

Placement correlation is evidence of co-location only — it is **not a
claim of causation**. Unscheduled pods without `spec.nodeName` are not
correlated.

**Investigation** — One click from detection to investigation. Every pod-level incident includes:
- OpsCart Assessment: what the pattern means and estimated investigation time, including whether the restart rate is accelerating
- Incident Timeline: an operational journal — first detected, restart milestones, severity changes, resolved/reoccurred — persisted across pod restarts
- Evidence: severity, first detected, restart count, state, age, owner
- Container Logs: bounded current/previous logs for one selected container at a time, fetched live and never persisted. Enabled by default in both the Helm chart and the raw manifest, which grant cluster-wide read-only `get` on `pods/log`. To disable it, set Helm `logs.enabled=false`, or in the raw manifest set `OPSCART_LOGS_ENABLED=false` and remove the rule ([how to disable](Upgrade-v1.18.0.md#log-viewing-in-helm-and-the-raw-manifest)).
- Blast Radius: replicas down, sibling pod health, services routing to the workload, ingress exposure, namespace-wide health, and a customer-impact heuristic (internal vs. possible external traffic)
- Recommended Investigation: numbered steps with High / Medium / Low confidence and specific kubectl commands
- Recent Events: last 10 events filtered to this pod
- Related Resources: ConfigMaps, Secrets, PVCs referenced by the pod spec

Namespace-level findings (unprotected namespaces, idle namespaces) get their own dedicated view — a sample NetworkPolicy and namespace-scoped remediation steps, not a pod investigation that doesn't apply.

**Node Investigation** — Node-condition incidents have a dedicated investigation view showing node identity, node pool, Kubernetes-reported condition status/reason/message, workload-placement correlation, and the incident timeline.

When a condition resolves, OpsCart preserves the last retained condition and placement evidence while clearly distinguishing it from the current node state. Node investigations provide read-only commands such as `kubectl describe node` and do not expose application Container Logs.

Node/workload relationships are labeled **correlated by node placement — not a claim of causation**.

**Incidents** — The full system of record: every incident this cluster has seen, active and resolved. Search by name, namespace, or issue type; filter by severity and status; sorted and paginated. Resolved incidents stay visible with recovery time, so you can see what was broken last week — not just what's broken now.

## Operational insights

**Security Posture** — CIS Kubernetes Benchmark scoring, workload-security findings, and per-pod NetworkPolicy selector coverage. NetworkPolicy analysis distinguishes ingress and egress coverage, detects directional default-deny policies, reports partially covered namespaces, and surfaces incomplete API checks rather than presenting an uncertain audit as a pass.

**Resource Hygiene** — Read-only review of resource states and drift evidence from the Kubernetes audit: PVC state and reference review, namespaces with no running Pods, Pod ownership, Service selector review, zero-replica workloads, Job and CronJob retention, ReplicaSet retention, and HPA and Ingress backend evidence. Findings are observations from the scan, not instructions: requested PVC capacity is neither measured idle storage nor confirmed reclaimable capacity, and resource age is time since creation. OpsCart never labels a resource safe to delete. Active Ingress routing and HPA failures are labeled as operational findings and stay in War Room and Incidents. Findings can be filtered, inspected and exported as CSV, XLSX or HTML. The page is served at `/waste`; the older `/optimizations` address redirects there.

**Capacity Simulation** — The third tab of **Nodes**. Tests whether each node pool could run on one fewer node using the pool's resource requests. See [Capacity Simulation](Capacity-Simulation.md).

**Cost analysis** — The dashboard does not present cost, pricing or savings. Provider-aware cost estimates and optional Azure billing remain available through the `opscart-scan` CLI and the documents [Cost Intelligence](07-Cost-Intelligence.md) and [Azure Billing](08-Azure-Billing.md). Existing dashboard API responses keep their fields for compatibility. With pricing disabled, `/refresh` and `/api/overview` (`total_monthly_cost`) and `/api/summary` (`monthly_cost`) return `0` without a pricing-availability flag; `/api/report` reports `Pricing disabled` and per-pool `pricing_available: false`. See the [upgrade notes](Upgrade-v1.18.0.md#legacy-json-pricing-limitations).

## Platform

**Operational Memory** — OpsCart remembers what happened. A lightweight local database tracks cluster snapshots, incident lifecycle (detected → milestones → resolved → reopened) as an append-only event journal, and analysis metadata. Powers trend arrows, sparklines, incident age, and the per-incident timeline. Backed by SQLite, persisted on a PVC that survives pod restarts and `helm uninstall`. Configurable retention (90 days by default) keeps the database from growing unbounded.

**Authentication** — Basic auth on by default with no disable path: environment variables, a Kubernetes Secret, or an auto-generated password logged at startup. For teams, front it with oauth2-proxy for Azure AD / Google / GitHub / OIDC — see [First login](Installation.md#first-login).

**Helm Chart** — Full Helm chart with configurable values, PVC-backed persistence, read-only RBAC, and non-root security context. See the [chart README](../helm/opscart-watcher/README.md) for persistence options, minikube notes, and all values.

**Agentless** — Runs as a single container. No sidecars, no DaemonSets, and no node access. Core analysis needs no cloud credentials.
