# Multi-cluster setup

One dashboard watches the contexts selected at startup. Use **Current Cluster** in the sidebar to switch the Overview and War Room. On War Room, selecting **All clusters** opens `/warroom?scope=all`; on Fleet Overview it continues to open Fleet Overview. The scope parameter is explicit, so a real context named `all` remains available at `/warroom?cluster=all`. A missing cluster parameter keeps the existing single-cluster default. AI is optional and configured once per dashboard. See [AI investigation](AI-Investigation.md).

## All Clusters War Room

The consolidated War Room reads each configured cluster's published scan. It does not start a scan or make Kubernetes requests. Rows retain their originating cluster for investigation, AI selection, incident history and kubectl commands. Only commands with a known cluster-to-context mapping are shown. Filters include cluster, namespace, severity, classification and text search; search also matches cluster names. The selected filters, tab, order, page size and page remain in the URL, so reload and browser Back/Forward restore the view. Investigation links carry a validated internal return route.

The queue has two orders. **Across clusters**, the default, keeps severity first and then lets reporting clusters take turns within each severity, so one busy cluster cannot fill the first pages. **Priority** (`order=priority`) ranks by severity and restart count across all clusters. Both contain the same findings; only their order differs. A single-cluster War Room always uses its own severity and restart ranking.

Queues show 25 rows for All Clusters and 10 for one cluster; `limit` accepts 10, 25, 50 or 100. Incidents accepts the same sizes as `per_page`, with defaults of 25 resources or 50 incident records. Unsupported sizes fall back to the default, and a page past the end shows the last page.

Only **Reporting** clusters contribute current findings and severity counters. Stale last-known findings are excluded, while the coverage disclosure identifies stale clusters and their last successful scan time. Connecting and Unavailable clusters likewise contribute no finding count; this means “unknown,” not “healthy.” Counts describe the complete current scope, before search, severity and classification filters or pagination. A cluster or namespace filter narrows that scope and its counters. The page preserves the existing live-finding definitions: pod and namespace findings plus observed node conditions. Open node incidents can remain in the priority queue while pending resolution, without increasing live counters.

The dashboard currently uses one Basic Auth gate for all configured clusters; it has no per-operator cluster authorization list. The aggregate view therefore covers every configured cluster visible to that authenticated dashboard user.

## Workstation

Point `KUBECONFIG` at one file or several. For Linux and macOS:

```bash
export KUBECONFIG="$HOME/.kube/east:$HOME/.kube/west"
```

For a Windows dashboard binary in Git Bash:

```bash
dir=$(cygpath -am "$HOME/.kube")
export KUBECONFIG="$dir/east;$dir/west"
```

Use the context names reported by the merged configuration:

```bash
kubectl config get-contexts
kubectl --context=east get namespaces
kubectl --context=west get namespaces
./opscart-dashboard --cluster east --clusters west --port 8081
```

For additional contexts use a comma-separated list in `--clusters`. If a request succeeds with an individual file and returns Unauthorized with the merged files, inspect the AUTHINFO column. Kubernetes uses the first definition for a shared name. Give different credentials unique user names and update each context's user reference. Likewise use distinct cluster names for different API servers.

## Helm

Provision an existing Secret in the dashboard namespace with one key per self-contained kubeconfig. Use credentials intended for the dashboard. Each target API server must be reachable from the dashboard pod and grant its identity the required read and watch permissions, including pod log reads when enabled. For exec authentication, the referenced executable must be installed in the runtime image. The v1.18.0 dashboard image does not include kubelogin.

Example values for a Secret with keys named east and west:

```yaml
kubeconfig:
  existingSecret: cluster-access
  keys: [east, west]
args:
  - --port=8080
  - --breakdown=deployment
  - --cluster=east
  - --clusters=west
```

The chart mounts only the selected files read-only and sets the Linux kubeconfig search path. The args list replaces the chart defaults, so include the flags your deployment uses. A single merged kubeconfig also works with a Secret key named `config` and the default keys list.

To verify a central deployment, switch to the remote context, open a known incident, and compare its focus pod and previous-run log with kubectl for that context. Use a restarted container for this check.

## Declarative cluster authentication

OpsCart v1.18.0 supports declarative cluster authentication through
`--clusters-config`. When upgrading from v1.17.0, use the v1.18.0
dashboard image or a compatible later version.

Create a ConfigMap in the dashboard namespace with a key named `clusters.yaml`.
Include each referenced public Kubernetes CA certificate as another key in
the same ConfigMap. For example, the contents of `clusters.yaml` could be:

```yaml
clusters:
  - name: remote
    auth:
      type: azure-workload-identity
    server: https://cluster.example.invalid
    caFile: /etc/opscart/clusters/remote-ca.pem
```

Use the actual Kubernetes API endpoint and its trusted CA. With the two
files in your working directory and the host context and namespace selected:

```bash
kubectl --context="$host_ctx" -n "$ns" create configmap cluster-files \
  --from-file=clusters.yaml --from-file=remote-ca.pem
```

Helm values for an existing dashboard service account:

```yaml
clustersConfig:
  existingConfigMap: cluster-files
  workloadIdentity: true
serviceAccount:
  create: false
  name: dashboard-reader
```

The service account must be annotated with the federated identity's client
ID. Configure federation for its exact namespace and name, and grant the
identity the required read permissions on each target cluster. For a
chart-created account, set `serviceAccount.annotations.azure\.workload\.identity/client-id`
using the literal YAML annotation key `azure.workload.identity/client-id`.
AI can stay disabled. The current AKS token source targets Azure public cloud.

The chart mounts the ConfigMap read-only at `/etc/opscart/clusters` and
supplies the flag. Remove explicit cluster-selection flags from `args`.
For mixed configurations, `kubeconfig.existingSecret` can still provide
credentials for entries with `auth.type: kubeconfig`. Store only configuration
and public CA certificates in the ConfigMap. Restart the dashboard after
changing cluster entries or a CA because it loads these at startup.

## Cluster availability and failure isolation

With more than one cluster configured, no cluster is special at startup. The
dashboard begins serving immediately and each cluster initializes on its own:
an unreachable or misauthenticated cluster, including the first one listed,
never stops the process or delays the others. A cluster whose client cannot be
built (for example while a workload identity token is not yet available) is
retried in the background with bounded, jittered exponential backoff and joins
automatically once it succeeds. A single-cluster deployment keeps its
fail-fast startup.

Fleet Overview and each cluster page report availability separately from
incident severity:

| State | Meaning |
|---|---|
| Connecting | Initializing; no scan completed yet. |
| Reporting | A recent scan is available; severity (Critical, Warning, Healthy) applies. |
| Stale | Earlier data exists but the cluster is not currently reporting. Pages show a notice with the last successful scan time; API responses add `X-OpsCart-Data-Status: stale`. |
| Unavailable | No scan has succeeded and the cause is known or synchronization did not complete. |

Only Reporting clusters show incident counts. Reasons are limited to sanitized
categories: Credential unavailable, Authentication failed, Permission denied,
Cluster unreachable, Client configuration error, and Synchronization
incomplete. Raw errors, endpoints and tokens are never displayed; detail
remains in the dashboard log. A cluster recovers automatically after a
transient connectivity, authentication or authorization failure, with no
restart. Incidents are never resolved from evidence gathered while a cluster is
degraded.

## Investigations during an outage

An incident stays investigable while its cluster is unreachable. When live
Kubernetes reads fail, the investigation page shows the retained incident
record (classification, workload, first detected, last observed, timeline and
recorded restarts) with a notice that live pod details, events and container
logs are unavailable, the cluster's availability and the last successful scan
time. Only an actual Kubernetes NotFound is reported as "pod not found"; other
failures are labelled Authentication failed, Permission denied, Connection
failed, Request timed out or Credential provider failure. Live reads are
bounded and follow the browser request's cancellation. No log content is
stored.

New AI analysis is refused while a cluster is not Reporting. An analysis
generated earlier remains visible, marked historical.

## Critical counts

| Label | Definition |
|---|---|
| Live critical findings (sidebar badge, War Room, Cluster Overview, Fleet) | Critical findings in the cluster's latest scan: one per affected pod, plus node conditions currently observed as critical. |
| Open critical incidents (Incidents registry) | Persisted incident records not yet resolved: one per workload and classification, including records whose finding has disappeared but is still within the 3-minute resolution delay, and records retained while a cluster is degraded. |

The two legitimately differ. For example, three crash-looping replicas of one
workload are three live findings and one incident; a workload that moves from
probe failure to crash loop leaves both records open until the earlier
classification has been absent for the resolution delay.
