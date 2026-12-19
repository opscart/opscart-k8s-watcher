# Installation

OpsCart runs as a single read-only container. The Helm chart is the canonical
installation path; the raw manifest is a quickstart.

## Helm (recommended)

```bash
helm install opscart-watcher ./helm/opscart-watcher \
  --namespace opscart-system \
  --create-namespace

kubectl port-forward -n opscart-system svc/opscart-watcher 8080:80
open http://localhost:8080
```

Incident history persists on a PVC by default. See the
[chart README](../helm/opscart-watcher/README.md) for storage options, the full
values reference and minikube-specific notes. Official container images support
both `linux/amd64` and `linux/arm64`.

## kubectl

```bash
kubectl apply -f https://raw.githubusercontent.com/opscart/opscart-k8s-watcher/main/deploy/dashboard.yaml
kubectl port-forward -n opscart-system svc/opscart-watcher 8080:80
open http://localhost:8080
```

Like the Helm chart, the raw manifest enables local container log viewing
(`OPSCART_LOGS_ENABLED=true`) and grants cluster-wide read-only `get` on
`pods/log`. Sending logs to an AI provider stays off. To disable log access,
see the [v1.18.0 upgrade notes](Upgrade-v1.18.0.md#log-viewing-in-helm-and-the-raw-manifest).

For one dashboard with several Kubernetes contexts, see
[Multi-cluster setup](Multi-Cluster.md).

## Developer build

```bash
git clone https://github.com/opscart/opscart-k8s-watcher.git
cd opscart-k8s-watcher
go build -o opscart-dashboard ./cmd/opscart-dashboard
./opscart-dashboard --cluster my-cluster --port 8080
```

## First login

OpsCart requires authentication by default. When `auth.existingSecret` is
empty, Helm creates a release-managed Secret and preserves its generated
credentials across pod restarts and chart upgrades.

```bash
kubectl get secret -n opscart-system opscart-watcher-auth \
  -o jsonpath='{.data.username}' | base64 --decode
echo
kubectl get secret -n opscart-system opscart-watcher-auth \
  -o jsonpath='{.data.password}' | base64 --decode
echo
```

To supply credentials yourself, create a Secret with `username` and `password`
keys and set `auth.existingSecret`:

```bash
kubectl create secret generic opscart-auth \
  --from-literal=username=admin \
  --from-literal=password=<your-password> \
  -n opscart-system
```

```yaml
auth:
  existingSecret: "opscart-auth"
```

Standalone execution without configured credentials still generates and logs a
random password at startup; that password changes when the process restarts.

For team deployments, authenticate at the ingress layer instead with [oauth2-proxy](../helm/opscart-watcher/values-oauth2-proxy-example.yaml) — supports Azure AD, Google, GitHub, and generic OIDC. See [Security](05-Security.md) for the full pattern and threat model.

## Reproduce OpsCart findings with the failure lab

Want to evaluate OpsCart without breaking workloads manually? The repository includes a self-contained Kubernetes failure lab with intentionally unhealthy and healthy workloads distributed across eight namespaces.

The lab exercises:

* CrashLoopBackOff
* OOMKilled
* Liveness probe failure
* ImagePullBackOff
* Privileged-container detection
* Missing NetworkPolicy coverage
* Unused PersistentVolumeClaims
* Zero-replica Deployments
* Healthy workloads for comparison

> **Warning:** The lab intentionally creates failing workloads, invalid image
> pulls, a privileged container, and unused storage claims. Run it only in a
> disposable or non-production Kubernetes cluster.

```bash
./examples/failure-lab/scripts/setup.sh

# Allow 30–60 seconds for failures and Kubernetes events to develop
opscart-scan triage \
  --cluster "$(kubectl config current-context)" \
  --next-steps

# Remove every lab-owned namespace and workload
./examples/failure-lab/scripts/cleanup.sh
```

See the [OpsCart Kubernetes Failure Lab](../examples/failure-lab/README.md) for the complete scenario inventory, setup instructions, validation commands, and cleanup procedure.

## Pricing is off by default

The dashboard makes no external pricing requests unless you opt in. To enable
node pricing for the backend and API, set Helm `pricing.source=auto` (or
`aws-api`), or `OPSCART_PRICING_SOURCE`/`--pricing-source` for a standalone
dashboard. Existing installations that relied on automatic pricing must set
this after upgrading. See the [chart README](../helm/opscart-watcher/README.md#pricing-dashboard).
