# OpsCart Watcher

**Kubernetes incident investigation with local diagnostic intelligence, across one cluster or many.**

[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Release](https://img.shields.io/github/v/release/opscart/opscart-k8s-watcher)](https://github.com/opscart/opscart-k8s-watcher/releases)
[![Docker](https://img.shields.io/badge/docker-ghcr.io%2Fopscart-blue)](https://ghcr.io/opscart/opscart-dashboard)
[![CI](https://github.com/opscart/opscart-k8s-watcher/actions/workflows/ci.yml/badge.svg)](https://github.com/opscart/opscart-k8s-watcher/actions/workflows/ci.yml)

**Read-only** · **No agents** · **Credential-free core** · **Single container**

OpsCart shows what is failing across your clusters, diagnoses workload failures from the evidence
Kubernetes and your containers provide, and recommends what to check next. Diagnosis runs locally
and needs no AI provider. Incident history survives pod restarts, and OpsCart never changes your
workloads.

![All Clusters War Room: workload findings from several clusters in one queue, with the selected finding's rank explained](docs/media/dashboard-war-room.png)

<sub>Screenshots show the dashboard rendering synthetic fixture data.</sub>

---

## Why OpsCart?

A healthy metrics dashboard does not always mean a healthy cluster. Crash loops, image pull
failures, probe failures, unhealthy nodes, missing NetworkPolicies and unattached storage are
spread across `kubectl`, events and several tools. OpsCart answers the questions an operator asks
during triage:

- **What is failing, and where?** One prioritized queue of workload, namespace and node findings, for one cluster or all of them.
- **Why?** A local diagnosis from pod state, events and, when you ask, bounded container logs.
- **What supports it?** The evidence behind each finding, and what that evidence does not establish.
- **What next?** A recommended next check, read-only commands and a way to verify recovery.
- **What changed?** A per-incident timeline: first detected, restart milestones, resolved, reoccurred.
- **What else needs attention?** Resource Hygiene, Security findings and node pool capacity simulation.

A replacement pod may be five minutes old while the workload's incident is weeks old. OpsCart
tracks the incident across pod replacements and keeps that history.

## Core capabilities

| Capability | What it gives you |
|------------|-------------------|
| OpsCart Intelligence | Local, evidence-based diagnosis of a workload failure with a next check and a recovery check. No AI provider needed. |
| On-demand log analysis | Extracts the application failure or exception from one selected container run. Logs are read on request and not stored. |
| Multi-cluster War Room | Findings from every reporting cluster in one queue, balanced across clusters or ranked by global priority. |
| Workload comparison | Configuration differences between two namespaces, in one cluster or two, with Excel and CSV export. See [Workload comparison](docs/Workload-Comparison.md#dashboard). |
| Fleet and cluster visibility | A fleet overview, a cluster selector, and explicit reporting, stale and unavailable states. |
| Incident history and timeline | Active and resolved incidents, tracked across pod replacements and persisted in SQLite. |
| Investigation evidence | State, events, resources and probes, blast radius, related resources and a bounded log viewer. |
| AI Analysis (optional) | A second opinion that cites numbered evidence. Off by default and sent only when an operator asks. |
| Resource Hygiene | Read-only review of resource states and drift, with exports. |
| Capacity Simulation | Could a node pool run on one fewer node, based on resource requests? |
| Security findings | Workload security posture findings and NetworkPolicy coverage. |
| CLI scanning | `opscart-scan` for triage, security, waste and report from a terminal. |

Details: [Dashboard features](docs/Dashboard-Features.md).

## Quick start

```bash
git clone https://github.com/opscart/opscart-k8s-watcher.git
cd opscart-k8s-watcher

helm install opscart-watcher ./helm/opscart-watcher \
  --namespace opscart-system \
  --create-namespace

kubectl port-forward -n opscart-system svc/opscart-watcher 8080:80
open http://localhost:8080
```

Helm creates the login credentials in a Secret:

```bash
kubectl get secret -n opscart-system opscart-watcher-auth -o jsonpath='{.data.username}' | base64 --decode; echo
kubectl get secret -n opscart-system opscart-watcher-auth -o jsonpath='{.data.password}' | base64 --decode; echo
```

Other options, such as the raw manifest, a developer build, your own credentials, oauth2-proxy
and the multi-cluster setup, are in [Installation](docs/Installation.md) and the
[chart README](helm/opscart-watcher/README.md). Images support `linux/amd64` and `linux/arm64`.

## OpsCart Intelligence

OpsCart Intelligence is the diagnosis at the top of a workload investigation. It is rule-based, runs
inside the dashboard and works with AI disabled.

![OpsCart Intelligence: a partial diagnosis naming the exception found in the previous run's logs, with a next check, impact and recovery check](docs/media/opscart-intelligence.png)

- **Kubernetes evidence first.** Opening an investigation diagnoses scheduling, image, configuration, memory, termination
  and probe failures from pod state and events. It does not read logs.
- **Log analysis on demand.** **Analyze logs locally** reads the start and recent tail of one selected container run
  (at most three requests, about 2.4 MiB), says what it covered, and discards the content after the analysis.
- **Application failures and exceptions.** Failures are recognized by structure, such as exception chains, Python
  tracebacks, Go panics and structured error records, so an unfamiliar exception type can still be reported.
- **Recommended next check.** One action aimed at the primary finding, with further checks under **View supporting evidence**.
- **Recovery verification.** What to observe before treating the failure as recovered. OpsCart does not run the check for you.
- **Stated limits.** Results are labelled **Supported finding**, **Partial diagnosis** or **Insufficient evidence**, and list
  what is not established, for example whether an application error caused the restarts. When no rule applies, OpsCart says so.

It does not find every root cause. Logs with no recognized failure are not evidence of a healthy application.

## Multi-cluster operations

Select **All clusters** in War Room to triage every configured cluster in one queue.

- **Across clusters** (default) ranks by severity, then lets clusters take turns so one busy cluster cannot fill the first page.
- **Priority** ranks by severity, then restart count, across all clusters.
- **Coverage is explicit.** Only reporting clusters contribute findings. Stale and unavailable clusters are named, not counted as healthy.
- **Navigation keeps context.** Filters, order, page and page size stay in the URL, and an investigation returns to the same view.
- **Page size** is 10, 25, 50 or 100 rows in War Room and Incidents.

**Incidents** is the full record, active and resolved, grouped by resource or listed by incident. Each entry links to its
investigation and timeline.

<details>
<summary>Incidents across clusters</summary>

![Incidents across clusters, with cluster coverage and one workload expanded to its finding](docs/media/incidents.png)

</details>

See [Multi-cluster](docs/Multi-Cluster.md).

## Investigation workflow

1. **Start in War Room.** Choose one cluster or all of them, pick a finding and read why it ranks there.
2. **Select Investigate.** **Evidence** opens with the OpsCart Intelligence diagnosis from Kubernetes evidence.
3. **Analyze the logs locally.** Choose a container and its current or previous run. The diagnosis updates in place.
4. **Check the evidence.** Compare the current observation, events, resources and probes, and read the container logs if needed.
5. **Do the next check, then verify recovery.** You run the commands. The incident timeline records what changed.
6. **Optionally get an AI second opinion.** Preview the outgoing request first, then review the cited result.

<details>
<summary>Container logs, events and probes</summary>

![Container logs, events and resource configuration for a crash-looping workload](docs/media/investigation-logs.png)

</details>

## Optional AI and privacy controls

AI Analysis is a separate, optional step and is disabled by default. Local diagnosis, log viewing and local log analysis
never start an AI provider request, and the local diagnosis is not added to one.

| Setting | Default | Controls |
|---------|---------|----------|
| `OPSCART_LOGS_ENABLED` (`logs.enabled`) | `true` | Whether the dashboard may read container logs at all |
| `OPSCART_AI_DISCLOSURE_MODE` (`ai.disclosureMode`) | `strict` | How identifiers in AI log excerpts are masked: `strict` or `balanced` |
| `OPSCART_AI_LOG_TRANSMISSION` (`logs.transmission`) | `off` | The most log-derived data an AI request may carry: `off`, `signals` or `excerpts` |
| `OPSCART_AI_INCIDENT_EVIDENCE` (`ai.incidentEvidence`) | `false` | Whether an AI request may include live incident evidence. Excerpts also require this. |

- **`signals`** sends fixed categories and counts, only through the separate **Investigate deeper** refinement, which is
  available when incident evidence is off.
- **`excerpts`** with incident evidence on can add one sanitized log excerpt to the request.
- **Preview evidence** shows the destination, model and full request body, and makes no provider call. Structured-only generation
  can run directly. Incident investigations with excerpt sharing enabled require a preview and explicit approval.
  Signal refinement also shows the complete request before you confirm.

> [!IMPORTANT]
> Sanitization is best effort. It does not guarantee that every credential, identifier or personal detail is removed.
> Review the outgoing evidence against your own policy before sending it.

The full setting matrix and transport rules are in [AI investigation](docs/AI-Investigation.md).

<details>
<summary>AI second opinion (simulated result)</summary>

![Simulated AI Analysis result showing a finding, a next check, a verification step and the numbered evidence used](docs/media/ai-analysis.png)

<sub>Simulated: the answer came from a local stub provider and a synthetic workload. No AI provider was called.</sub>

</details>

## Capacity Simulation

On **Nodes → Capacity simulation**, OpsCart tests whether each node pool could go from N to N−1 nodes.

- **Full-pool consolidation:** all movable Pods in the pool may be placed again, including Pods on retained nodes.
- **Request-based:** placement uses resource requests and usable capacity, not live utilization.
- **Scheduling constraints:** readiness, taints, selectors, affinity, topology spread, storage topology and Pod limits.
- **Evidence-backed outcomes:** Feasible, Blocked, Inconclusive, Insufficient evidence or No candidate, each with its evidence.
- **Limitations:** PodDisruptionBudgets and runtime consumption are not evaluated and application availability is not verified.
  A result does not guarantee drain safety or workload availability.

<details>
<summary>Capacity Simulation with an expanded result</summary>

![Capacity Simulation with a feasible pool expanded to show remaining capacity after the simulation](docs/media/capacity-simulation.png)

</details>

See [Capacity Simulation](docs/Capacity-Simulation.md).

## Architecture

Each cluster has its own informers, snapshots and analysis. Investigations add targeted reads only when an operator opens
or requests them. Solid lines are local processing and dashboard traffic; dotted lines are on-demand Kubernetes reads and
optional AI provider calls.

```mermaid
flowchart TB
    K[Kubernetes API]
    UI[Web dashboard]
    CLI[opscart-scan CLI]
    AI[Configured AI provider]

    subgraph OPS[OpsCart dashboard]
        direction TB

        subgraph BG[Background analysis, per cluster]
            I[client-go informers]
            S[Immutable cluster snapshots]
            A[Local analyzers]
        end

        DB[(SQLite incident history)]
        P[Published findings]
        D[Dashboard server]

        subgraph LOCAL[OpsCart Intelligence, local]
            E[Kubernetes evidence]
            L[Log failure extraction]
            R[Diagnostic rules]
        end

        subgraph OPTAI[Optional AI Analysis]
            B[Evidence selection and sanitization]
            G[Log sharing policy]
            V[Response validation]
        end
    end

    K -->|List and watch| I
    I --> S
    S -->|Coalesced changes and clock| A
    A --> P
    A --> DB
    P --> D
    DB --> D
    UI <--> D

    D -->|Open investigation| E
    E -.->|Pod and event reads| K
    E --> R
    D -->|Analyze logs locally| L
    L -.->|One bounded log read| K
    L --> R
    R -->|Diagnosis| D

    D -->|Operator request| B
    P --> B
    DB --> B
    B -.->|Live evidence, if enabled| K
    B --> G
    G -.->|Permitted request| AI
    AI -.->|Response| V
    V --> D

    CLI -->|One-shot reads| K

    classDef kube fill:#326CE5,color:#fff,stroke:#2656b8
    classDef engine fill:#164e63,color:#fff,stroke:#0891b2
    classDef storage fill:#374151,color:#fff,stroke:#6b7280
    classDef ai fill:#5b21b6,color:#fff,stroke:#8b5cf6
    classDef client fill:#065f46,color:#fff,stroke:#10b981

    class K kube
    class I,S,A,P,D,E,L,R engine
    class DB storage
    class AI,B,G,V ai
    class CLI,UI client
```

- **Event-driven acquisition:** informers keep per-cluster caches without repeatedly listing all Kubernetes resources.
- **Local analysis:** health, security, resource hygiene, capacity and incident diagnosis are evaluated in the dashboard.
- **Incident history:** SQLite retains incidents and their transitions when persistence is enabled. Log content is not stored.
- **Optional AI:** requests are operator-initiated, checked against the log sharing policy and validated before display.

The dashboard operates without an AI provider or external cloud pricing services by default. Cluster access remains read-only.

## Security

| Property | Detail |
|----------|--------|
| **Cluster permissions** | Read-only ClusterRole: `get`, `list` and `watch`, plus an optional `get` on `pods/log` (cluster-wide, on by default in both Helm and the raw manifest; used by the log viewer, local log analysis and, when permitted, AI evidence; disable with Helm `logs.enabled=false`, or in the raw manifest by setting `OPSCART_LOGS_ENABLED=false` and removing the rule, see [upgrade notes](docs/Upgrade-v1.18.0.md#log-viewing-in-helm-and-the-raw-manifest)) |
| **Mutations** | None. OpsCart never modifies cluster state. |
| **Container** | `scratch` base, non-root (UID 65534), statically compiled binary. CI scans every image build with Trivy and fails on fixable HIGH or CRITICAL findings. |
| **Authentication** | Basic auth on by default with no disable path; front it with oauth2-proxy for teams |
| **External calls** | No telemetry. The dashboard makes no pricing requests by default (`pricing.source=none`); opting in with `auto` or `embedded` sends Azure pricing requests to the public Azure Retail Prices API, and `aws-api` to the AWS Price List API. The `opscart-scan` CLI defaults to `auto`, so its cost commands query the Azure Retail Prices API on Azure clusters. Operator-initiated AI requests go to the configured provider when enabled. |

See [Security](docs/05-Security.md) for the threat model.

## Documentation

| Topic | Document |
|-------|----------|
| Installation and first login | [Installation](docs/Installation.md) |
| Helm values, persistence, RBAC options | [Chart README](helm/opscart-watcher/README.md) |
| Multi-cluster setup | [Multi-cluster](docs/Multi-Cluster.md) |
| RBAC and threat model | [Security](docs/05-Security.md), [ClusterRole template](helm/opscart-watcher/templates/clusterrole.yaml) |
| AI configuration and privacy | [AI investigation](docs/AI-Investigation.md) |
| Dashboard features | [Dashboard features](docs/Dashboard-Features.md) |
| Capacity Simulation | [Capacity Simulation](docs/Capacity-Simulation.md) |
| Comparing namespaces and clusters | [Workload comparison](docs/Workload-Comparison.md) |
| Background analysis diagram | [Event-driven cluster state](docs/opscart-architecture-current.png) |
| Upgrading from v1.18.0 | [Upgrade notes for v1.19.0](docs/Upgrade-v1.19.0.md) |
| Upgrading from v1.17.0 | [Upgrade notes for v1.18.0](docs/Upgrade-v1.18.0.md) |
| Incident identity (internal design; not an available feature) | [Investigation episode identity](docs/Investigation-Episode-Identity.md) |
| CLI | [CLI reference](docs/CLI.md) |
| Cost analysis (CLI; dashboard opt-in) | [Cost Intelligence](docs/07-Cost-Intelligence.md), [Azure Billing](docs/08-Azure-Billing.md) |
| Reproduce findings | [Failure lab](examples/failure-lab/README.md) |
| Roadmap | [Roadmap and handoff](docs/OpsCart-Roadmap-and-Handoff.md) |

<details>
<summary>More demos (earlier versions)</summary>

CLI triage demo:

![OpsCart CLI showing severity-ranked triage and operational history](docs/media/opscart-cli-triage.gif)

Demo video, recorded on an earlier version; the dashboard has changed since:

[![OpsCart Watcher demo video](https://img.youtube.com/vi/BAu-zp48Hh8/maxresdefault.jpg)](https://youtube.com/watch?v=BAu-zp48Hh8)

</details>

## Contributing

Issues and pull requests are welcome. Please keep changes scoped, add tests for behavior changes, and run
`go test ./...`, `go vet ./...` and `go build ./...` before opening a pull request. Engineering conventions are in
[AGENTS.md](AGENTS.md). Report security concerns privately to [info@opscart.com](mailto:info@opscart.com).

## License

MIT. See [LICENSE](LICENSE).

OpsCart is an awareness tool, not a formal compliance audit. Use [kube-bench](https://github.com/aquasecurity/kube-bench)
for official CIS compliance.

**Author:** Shamsher Khan — [opscart.com](https://opscart.com) · [IEEE Senior Member](https://ieee.org) · [DZone Core Member](https://dzone.com/users/shamsher_khan)
