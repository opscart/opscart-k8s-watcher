# OpsCart Watcher

**Kubernetes incident investigation and operational visibility, backed by evidence.**

[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Release](https://img.shields.io/github/v/release/opscart/opscart-k8s-watcher)](https://github.com/opscart/opscart-k8s-watcher/releases)
[![Docker](https://img.shields.io/badge/docker-ghcr.io%2Fopscart-blue)](https://ghcr.io/opscart/opscart-dashboard)
[![CI](https://github.com/opscart/opscart-k8s-watcher/actions/workflows/ci.yml/badge.svg)](https://github.com/opscart/opscart-k8s-watcher/actions/workflows/ci.yml)

**Read-only** · **No agents** · **Credential-free core** · **Single container**

OpsCart shows what is failing in your clusters, what changed, and the evidence behind each
diagnosis. It remembers incident history across pod restarts, lets you read container logs on
demand, and tells you what to investigate next. It never changes your workloads.

![War Room: prioritized workload findings with the selected incident's evidence and a read-only kubectl command](docs/media/dashboard-war-room.png)

<sub>Screenshots use a synthetic fixture cluster rendered by the dashboard.</sub>

---

## Why OpsCart?

A healthy metrics dashboard does not always mean a healthy cluster. Crash loops, image pull
failures, probe failures, unhealthy nodes, missing NetworkPolicies and unattached storage are
spread across `kubectl`, events and several tools. OpsCart answers the questions an operator asks
during triage:

- **What is failing?** A prioritized queue of workload, namespace and node findings.
- **What changed?** A per-incident timeline: first detected, restart milestones, resolved, reoccurred.
- **What supports the diagnosis?** Observed state, events, configuration and bounded container logs.
- **What next?** Read-only investigation steps, with optional AI analysis that cites its evidence.
- **Which resources need attention?** Resource Hygiene and Security findings.
- **Can workloads fit?** Request-based node pool capacity simulation.

A replacement pod may be five minutes old while the workload's incident is weeks old. OpsCart
tracks the incident at the workload level and keeps that history.

## Core capabilities

| Capability | What it gives you |
|------------|-------------------|
| Fleet and cluster visibility | One dashboard for several Kubernetes contexts, with a fleet overview and a cluster selector. |
| War Room | Prioritized findings with severity, restarts and the reason for each rank. |
| Workload-scoped incidents | Incident identity follows the workload, not the current pod. |
| Incident history and timeline | Every incident the cluster has seen, active and resolved, persisted in SQLite. |
| Evidence-based investigation | State, events, configuration, resources and probes, blast radius and next steps. |
| On-demand container logs | Bounded current or previous logs for one container, fetched live and never stored. |
| AI Analysis (optional) | A finding, next check and verification, citing numbered evidence. Off by default. |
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

## Investigation workflow

1. **Start in War Room.** Pick the top finding and read why it ranks first.
2. **Open the investigation.** Check the timeline, state, events, resources and probes.
3. **Read the logs.** In Evidence, load the previous or current logs of one container.
4. **Decide the next check.** Follow the recommended read-only steps and `kubectl` commands.
5. **Optionally ask AI Analysis.** Preview the outbound evidence first, then review the cited result.

![Container logs, events and resource configuration for a crash-looping workload](docs/media/investigation-logs.png)

## Optional AI and privacy controls

AI Analysis is optional and disabled by default. It needs a configured provider and model.

- **Local log viewing is separate from AI.** Viewing logs in the dashboard never sends them anywhere.
- **AI log transmission defaults to off,** for every provider, including private models.
- **Signals and excerpts are separate permissions.** `logs.transmission` is `off`, `signals` (structured signals only) or `excerpts`.
  Sanitized excerpts also require `ai.incidentEvidence`.
- **Previews disclose what leaves the cluster.** **Preview evidence** shows the provider, destination origin, model and the
  full request body before anything is sent. Previewing makes no provider call.
- **Recommendations never execute.** OpsCart does not change Kubernetes resources; the operator decides.

Credential redaction applies before excerpts enter the evidence snapshot, but application messages can still contain
sensitive data, so review the preview. Configuration and transport rules are in
[AI investigation](docs/AI-Investigation.md).

<details>
<summary>AI Analysis with evidence citations</summary>

![AI Analysis showing a finding, a next check, a verification step and the numbered evidence used](docs/media/ai-analysis.png)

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

OpsCart uses an event-driven architecture built on Kubernetes
informers. Each cluster maintains independent snapshots for
local analysis, incident tracking and operational investigation.

```mermaid
flowchart TB
    K[Kubernetes API]
    CLI[opscart-scan CLI]

    subgraph OPS[OpsCart Dashboard]
        direction TB

        I[Client-go Informers]
        S[Immutable Cluster Snapshots]
        A[Local Analysis Engine]
        DB[(SQLite Incident History)]
        D[Dashboard Server]
        E[Investigation and Evidence]

        I --> S
        S -->|Coalesced changes| A
        A --> D
        A --> DB
        DB -->|Incident history| D
        D <--> E
    end

    K -->|List and watch| I
    CLI -->|One-shot reads| K
    E -.->|On-demand reads| K
    E -.->|Optional AI requests| AI[AI Provider]
    D <--> UI[Web Dashboard]

    classDef kube fill:#326CE5,color:#fff,stroke:#2656b8
    classDef engine fill:#164e63,color:#fff,stroke:#0891b2
    classDef storage fill:#374151,color:#fff,stroke:#6b7280
    classDef ai fill:#5b21b6,color:#fff,stroke:#8b5cf6
    classDef client fill:#065f46,color:#fff,stroke:#10b981

    class K kube
    class I,S,A,D,E engine
    class DB storage
    class AI ai
    class CLI,UI client
```

- **Event-driven acquisition** — Informers maintain per-cluster caches without repeatedly listing all Kubernetes resources.
- **Local analysis** — Kubernetes health, security, resource hygiene and capacity simulations are evaluated locally.
- **Incident history** — SQLite retains incident episodes,
  transitions and historical observations when persistence is enabled.
- **Evidence collection** — Operators can request targeted Kubernetes evidence and container logs.
- **Optional AI** — Provider requests are operator-initiated and governed by configurable evidence-sharing policies.

The dashboard operates without an AI provider or external cloud pricing services by default. Cluster access remains read-only.

## Security

| Property | Detail |
|----------|--------|
| **Cluster permissions** | Read-only ClusterRole: `get`, `list` and `watch`, plus an optional `get` on `pods/log` (cluster-wide, on by default in both Helm and the raw manifest; disable with Helm `logs.enabled=false`, or in the raw manifest by setting `OPSCART_LOGS_ENABLED=false` and removing the rule, see [upgrade notes](docs/Upgrade-v1.18.0.md#log-viewing-in-helm-and-the-raw-manifest)) |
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
| Architecture diagram | [Current architecture](docs/opscart-architecture-current.png) |
| Upgrading from v1.17.0 | [Upgrade notes for v1.18.0](docs/Upgrade-v1.18.0.md) |
| Incident identity (internal design; not a v1.18.0 feature) | [Investigation episode identity](docs/Investigation-Episode-Identity.md) |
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
