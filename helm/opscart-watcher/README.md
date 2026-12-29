# OpsCart Watcher — Helm Chart

Read-only Kubernetes operational triage dashboard with persistent
operational memory (incident history, timelines).

## Prerequisites

- Kubernetes 1.24+
- Helm 3.0+
- A default StorageClass (for persistence; see [Persistence](#persistence))

## Install

```bash
helm install opscart-watcher ./helm/opscart-watcher \
  --namespace opscart-system \
  --create-namespace

# Access the dashboard
kubectl port-forward -n opscart-system svc/opscart-watcher 8080:80
```

Open http://localhost:8080

> The chart does not create the namespace itself — always pass
> `--create-namespace` on first install.

## Authentication

When `auth.existingSecret` is empty, Helm creates a release-managed Secret and
preserves its generated credentials across pod restarts and upgrades. Retrieve
them with:

```bash
kubectl get secret -n opscart-system opscart-watcher-auth \
  -o jsonpath='{.data.username}' | base64 --decode
echo
kubectl get secret -n opscart-system opscart-watcher-auth \
  -o jsonpath='{.data.password}' | base64 --decode
echo
```

To manage credentials yourself, create a Secret containing `username` and
`password`, then set:

```yaml
auth:
  existingSecret: "opscart-auth"
```

The existing-Secret path remains compatible with existing installations.

## Uninstall

```bash
helm uninstall opscart-watcher -n opscart-system
```

The PVC holding incident history is **intentionally kept** on uninstall
(`helm.sh/resource-policy: keep`). To discard all operational memory:

```bash
kubectl delete pvc opscart-watcher -n opscart-system
kubectl delete namespace opscart-system   # if no longer needed
```

## Persistence

Incident history and timelines are stored in SQLite on a PVC (default
1Gi, ReadWriteOnce). Enabled by default.

| Scenario | Setting |
|----------|---------|
| Use a specific StorageClass | `--set persistence.storageClassName=<name>` |
| Use a pre-created PVC | `--set persistence.existingClaim=<name>` |
| Disable (ephemeral, history lost on restart) | `--set persistence.enabled=false` |

When persistence is enabled the Deployment uses `strategy: Recreate` —
an RWO volume cannot be mounted by the old and new pod simultaneously,
so upgrades incur brief downtime. This is expected.

When Helm persistence is enabled, failure to open the database stops startup
instead of silently using ephemeral storage. Check the pod logs and the
permissions and node-placement sections below.

### Volume permissions (hostPath provisioners, minikube default)

The pod runs as non-root (UID 65534). Some provisioners — including
minikube's default `hostpath-provisioner` — do not honor `fsGroup`, so
the volume is created root-owned and unwritable. Fix with the bundled
init container:

```bash
helm upgrade opscart-watcher ./helm/opscart-watcher -n opscart-system \
  --set volumePermissions.enabled=true
```

This runs a root `busybox` init container that chowns `/data` before the
dashboard starts. Not needed on CSI drivers that honor fsGroup
(EBS, Azure Disk, GKE PD, etc.).

### Multi-node minikube

minikube's default hostPath PVs have **no node affinity** — if the pod
is rescheduled to a different node it mounts an empty directory and
history appears to reset (incidents re-detected with new timestamps).
Options:

```bash
# Workaround: pin the pod to the node holding the volume
helm upgrade ... --set nodeSelector."kubernetes\.io/hostname"=<node>

# Preferred: use the CSI hostpath driver (real node affinity)
minikube addons enable volumesnapshots
minikube addons enable csi-hostpath-driver
helm upgrade ... --set persistence.storageClassName=csi-hostpath-sc
```

## Local development images

Official images support `linux/amd64` and `linux/arm64`.

With `image.pullPolicy=Never`, kubelet requires the image to be loaded
under the **exact** `repository:tag` the chart renders — there is no
fuzzy matching:

```bash
docker build -t ghcr.io/opscart/opscart-dashboard:dev .
minikube image load ghcr.io/opscart/opscart-dashboard:dev
helm upgrade ... --set image.tag=dev --set image.pullPolicy=Never
```

## Container log preview

The Investigation page can fetch a bounded live preview for one container at
a time, including separate application and sidecar containers such as
`app` and `istio-proxy`. Current and previous container logs are selectable;
previous logs are available only after that container has restarted.

**Analyze logs locally** on the same page uses the same access to diagnose one
selected container run. It runs in the dashboard, stores no log content and
contacts no AI provider.

Log access is enabled by default. Because application logs may contain
sensitive data, disable it when dashboard users should not have access to
application logs:

```bash
helm upgrade opscart-watcher ./helm/opscart-watcher \
  --namespace opscart-system \
  --reuse-values \
  --set logs.enabled=false
```

When enabled, the chart adds only `get` on the `pods/log` subresource. The log viewer
reads the last 200 lines, up to 256 KiB. Local analysis reads up to about 2.4 MiB
of one run in at most three requests. Logs are fetched directly from
Kubernetes, returned with `Cache-Control: no-store`, and never written to the
OpsCart SQLite database. There is no combined-container view or download.

## AI analysis

AI analysis is disabled by default. It is manual and read-only: an operator
must request each analysis of a supported active issue. The dashboard sends
evidence it has selected and sanitized, not Secret objects, whole Kubernetes
objects or unsanitized logs, and it does not execute cluster actions.
Sanitization is best effort and does not guarantee complete credential
removal: review the outgoing evidence with **Preview evidence** before sending
it. Local diagnosis does not need AI. See
[how the settings combine](../../docs/AI-Investigation.md#how-the-settings-combine).

Local log viewing is controlled by `logs.enabled` and its existing RBAC and authentication. AI log sharing is separately controlled by the quoted string `logs.transmission` (`OPSCART_AI_LOG_TRANSMISSION` locally). The default `"off"` sends no log-derived data to any provider. `"signals"` allows only operator-initiated structured signal refinement. `"excerpts"` also permits bounded sanitized excerpts in incident investigations when `ai.incidentEvidence=true`. No mode shares logs when `logs.enabled=false`.

To use **Investigate deeper** for structured signals, leave `ai.incidentEvidence=false` and enable `logs.enabled` with transmission set to `"signals"` or `"excerpts"`. The incident-evidence UI hides that separate refinement action. With incident evidence enabled and transmission set to `"signals"`, the initial investigation sends no log content. Local review of container logs remains independent of the transmission setting.

Upgrades with no transmission setting remain `"off"`, even if incident evidence was already enabled. To restore structured signals, explicitly set `logs.transmission="signals"`. To restore incident excerpts, explicitly set `logs.transmission="excerpts"` and `ai.incidentEvidence=true`. For a local dashboard, set `OPSCART_AI_LOG_TRANSMISSION=signals` or `excerpts` and, for excerpts, `OPSCART_AI_INCIDENT_EVIDENCE=true`. Restart the dashboard after changing the setting. The dashboard only proposes changes; it makes no workload mutations.

Use an approved HTTPS endpoint. The dashboard rejects plaintext HTTP for
remote providers at startup, including in-cluster services. If your inference
server only speaks HTTP, terminate TLS at an approved gateway and review
the remaining network path. The dashboard must trust the issuer and the
certificate must cover the configured host. Check gateway forwarding and
data retention before enabling evidence sharing. The chart does not expose
a plaintext override.

### Azure Foundry with Workload Identity

Use the hosting cluster's OIDC issuer. Federate the identity with
`system:serviceaccount:<release-namespace>:opscart-dashboard` and grant
inference access to the intended deployment. Adjust the subject if you
change the service account name. The chart does not create Azure resources.

```yaml
ai:
  enabled: true
  provider: azure-foundry
  authMode: workload-identity
  baseURL: https://example.openai.azure.com/openai/v1
  model: example-deployment
serviceAccount:
  annotations:
    azure.workload.identity/client-id: "<managed-identity-client-id>"
```

Replace the endpoint, deployment and client ID. The chart sets the pod label
`azure.workload.identity/use` automatically and omits the AI API key reference.
For an existing service account, set `serviceAccount.create=false`, specify
its name, and apply the annotation separately. Billing and AI share the pod
identity when both use workload identity. Azure CLI login is for local use.

### API key authentication

Use `ai.authMode=api-key` (default) with `openai` or `azure-foundry`.
For Foundry supply the Azure endpoint ending in `/openai/v1` and the
deployment name. Create the credential Secret in the release namespace:

~~~bash
kubectl create secret generic opscart-ai --namespace opscart --from-literal=api-key='replace-with-provider-key'
~~~

Copy the example file and edit it for your environment — see
`values-ai.example.yaml` for the internal-hosted and third-party patterns,
with the trade-off documented inline:

~~~bash
cp helm/opscart-watcher/values-ai.example.yaml helm/opscart-watcher/values-ai.yaml
~~~

From the repository root, apply that file with its actual path:

~~~bash
helm upgrade --install opscart helm/opscart-watcher --namespace opscart --create-namespace -f helm/opscart-watcher/values-ai.yaml
~~~

The chart never creates, renders, or persists the provider credential. It reads
the selected key from the existing Secret into the dashboard process.

For the openai adapter, the configured baseURL determines the
actual destination, so it may point to an approved internal service. That
service must implement the Responses API used by this adapter, including
POST /responses, strict structured output, and the completed response envelope.
Chat Completions compatibility alone is insufficient.

For an internal endpoint, use a cluster-reachable HTTPS URL. Within the
dashboard Pod, 127.0.0.1 refers to the Pod itself and does not reach a laptop or
a separate GPU VM.

Verify the rendered configuration without printing the Secret value:

~~~bash
kubectl rollout status deployment/opscart-watcher -n opscart

kubectl get deployment opscart-watcher -n opscart -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}{"\n"}{end}' |
  grep '^OPSCART_AI_'
~~~

The Settings page reports Enabled or Disabled. When enabled it shows only the
provider and model; the base URL, Secret name, and credential are not rendered.

## Scheduling and host access

For a dashboard watching only remote contexts, configure the
[mounted kubeconfigs](../../docs/Multi-Cluster.md) and set `rbac.create=false`
to omit the host ClusterRole and ClusterRoleBinding. This leaves the service
account available for identity federation. Each target still needs read and
watch access, plus pod log access if enabled. Disabling host RBAC during an
upgrade removes previously managed grants. Check every target first.

```yaml
nodeSelector:
  pool: shared
tolerations:
  - key: dedicated
    operator: Equal
    value: shared
    effect: NoSchedule
```

Run `bash scripts/check-helm.sh` from the repository root to test rendering.

## Configuration

| Parameter | Default | Description |
|-----------|---------|-------------|
| `clustersConfig.existingConfigMap` | empty | Mount an existing cluster configuration and CA bundle. See [declarative cluster authentication](../../docs/Multi-Cluster.md#declarative-cluster-authentication). |
| `clustersConfig.workloadIdentity` | `false` | Request Azure workload identity injection for cluster access independently of AI. |
| `kubeconfig.existingSecret` | empty | Existing Secret holding dashboard kubeconfigs. See [multi-cluster setup](../../docs/Multi-Cluster.md). |
| `kubeconfig.keys` | `[config]` | Secret keys to mount as kubeconfig files, in merge order. |
| `image.repository` | `ghcr.io/opscart/opscart-dashboard` | Image repository |
| `image.tag` | `v1.19.0` | Image tag |
| `image.pullPolicy` | `Always` | Pull policy |
| `persistence.enabled` | `true` | Persist incident history on a PVC |
| `persistence.size` | `1Gi` | PVC size |
| `persistence.storageClassName` | `""` | StorageClass (empty = cluster default) |
| `persistence.existingClaim` | `""` | Use a pre-created PVC |
| `pricing.source` | `none` | Dashboard pricing source. `none` makes no external pricing request. `auto`/`embedded` (identical for Azure) both query the public Azure Retail Prices API for Azure nodes; only `none` guarantees no requests; `aws-api` queries the AWS Price List API. The CLI is unaffected. |
| `logs.enabled` | `true` | Enable bounded, non-persistent container log reads for the viewer and local analysis |
| `logs.transmission` | `"off"` | Maximum AI log sharing: `"off"`, `"signals"`, or `"excerpts"` |
| `ai.enabled` | `false` | Enable manual AI analysis |
| `ai.incidentEvidence` | `false` | Enable incident-specific evidence; excerpts also require explicit `logs.transmission="excerpts"` |
| `ai.disclosureMode` | `strict` | How identifiers in excerpts are masked: `strict` replaces each whole; `balanced` also shows the first two octets of private IPv4 addresses and up to three characters of operational logins |
| `rbac.create` | `true` | Create host ClusterRole and binding |
| `tolerations` | `[]` | Pod scheduling tolerations |
| `podLabels` | `{}` | Extra pod labels. Chart selectors and required identity labels take precedence |
| `podAnnotations` | `{}` | Extra pod annotations |
| `ai.authMode` | `api-key` | API key or `workload-identity` for Foundry |
| `ai.provider` | `openai` | Provider adapter |
| `ai.baseURL` | `https://api.openai.com/v1` | HTTPS Responses API base URL |
| `ai.model` | `""` | Required model name when enabled |
| `ai.timeout` | `30s` | Provider request timeout |
| `ai.existingSecret` | `""` | Existing Secret containing the provider credential |
| `ai.apiKeyKey` | `api-key` | Credential key within the existing Secret |
| `volumePermissions.enabled` | `false` | Root init container to chown the data volume |
| `nodeSelector` | `{}` | Pod node selector |
| `service.type` | `ClusterIP` | Service type |
| `resources.requests.cpu` | `100m` | CPU request |
| `resources.requests.memory` | `64Mi` | Memory request |
| `resources.limits.cpu` | `500m` | CPU limit |
| `resources.limits.memory` | `256Mi` | Memory limit |

## Security

- Runs as non-root (UID 65534)
- Read-only ClusterRole (`get`/`list`/`watch`; includes `get` on `pods/log` by default and removes it when `logs.enabled=false`)
- Core scanning requires no cloud credentials; the dashboard makes no pricing requests unless `pricing.source` opts in (Azure Retail Prices API needs no credentials). Optional AWS
  public pricing uses workload identity; see
  [Cost Intelligence](../../docs/07-Cost-Intelligence.md).
- No agents, no mutations
- Image built FROM scratch
- The optional `volumePermissions` init container runs as root by
  design (one-shot chown); disabled by default

## Pricing (dashboard)

`pricing.source` defaults to `none`: the dashboard makes **no** external pricing
request. Node pool discovery, scheduling evidence, Capacity Simulation, Resource
Hygiene and all operational findings work without pricing. Pool pricing is
reported as unavailable, and the JSON monetary fields (`total_monthly_cost`,
`monthly_cost` and per-pool costs) keep their names and types but read `0`
because they cannot distinguish "unavailable" from zero; check each pool's
`pricing_available` field. Zero does not mean the infrastructure is free.

To opt in, set `pricing.source` to `auto` or `embedded` (public Azure Retail
Prices API, Azure nodes only) or `aws-api` (AWS Price List API; requires AWS
credentials such as workload identity). Any other value fails `helm template`
and `helm install`.

**Upgrading:** earlier releases priced Azure clusters automatically. After
upgrading, pricing stays off until you set `pricing.source=auto`. The
`opscart-scan` CLI is unaffected. The dashboard reads `OPSCART_PRICING_SOURCE`
(the CLI reads the same variable), so do not export `none` in a shell used to
run `opscart-scan cloud-costs`.
