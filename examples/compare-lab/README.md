# OpsCart Compare laboratory

Three local Kind clusters with synthetic workloads, and a runner that compares
their live objects with `pkg/compare` and checks the results against
expectations written independently of the engine.

All names, addresses and credentials are invented. The clusters are disposable.

## Requirements

Docker, Kind, `kubectl` and Go (the version in `go.mod`). Measured with Docker
Desktop 28.4.0 (8 CPUs, 10 GB) on Apple silicon, Kind v0.31.0 and `kubectl`
v1.35.1.

| Image | Reference |
|---|---|
| Kind node | `kindest/node:v1.35.0@sha256:452d707d4862f52530247495d180205e029056831160e22870e37e3f6c1ac31f` |
| Running application Pods | `busybox:1.37.0` |
| Digest scenario | `opscart-compare-lab/digest-demo:1.0.0`, built locally from [images/digest-demo](images/digest-demo/Dockerfile) |

Inventory workloads name images under `registry.example.test`, which does not
exist. They have zero replicas, or a node selector that matches no node, so
nothing pulls them. Scaling one up gives `ImagePullBackOff`.

## Operate

Run from the repository root.

```sh
examples/compare-lab/scripts/lab.sh preflight
examples/compare-lab/scripts/lab.sh create  --profile full
examples/compare-lab/scripts/lab.sh deploy  --profile full
examples/compare-lab/scripts/lab.sh verify  --profile full
examples/compare-lab/scripts/lab.sh status
examples/compare-lab/scripts/lab.sh destroy --confirm opscart-compare-lab
```

| Profile | Contents | Comparisons |
|---|---|---|
| `smoke` (default) | `opscart-nonprod`: `dev-orders`, `qe-orders` | COMP-01, NONE-01 |
| `regional` | smoke, and `orders` in both production clusters | adds COMP-02 |
| `full` | everything | all |

`create` and `deploy` can be repeated. A larger profile adds to a smaller one.

### Safety

- The kubeconfig is `~/.opscart-compare-lab/kubeconfig`
  (`OPSCART_COMPARE_LAB_STATE` moves it, to a place outside the repository). The
  default kubeconfig and the current context are not read or changed.
- A cluster is used only if this laboratory created it: the node container ID
  matches the recorded one, the context points at that node's loopback port, and
  the cluster holds the ownership marker `kube-system/opscart-compare-lab-owner`.
  An existing cluster with a laboratory name is refused.
- An existing namespace without the label `opscart.io/compare-lab=true` is
  refused. Server-side apply fails instead of overwriting another owner's field.
- `destroy` verifies every cluster before it deletes the first.

To look around:

```sh
kubectl --kubeconfig ~/.opscart-compare-lab/kubeconfig --context kind-opscart-nonprod get deploy -n dev-orders
```

## Check the dashboard

Start a dashboard on the three clusters, on a port and database of its own:

```sh
KUBECONFIG=~/.opscart-compare-lab/kubeconfig OPSCART_DB_PATH=/tmp/compare-lab.db \
  OPSCART_AUTH_USER=review OPSCART_AUTH_PASS='<choose one>' \
  go run ./cmd/opscart-dashboard --port 18110 --cluster kind-opscart-nonprod \
  --clusters kind-opscart-prod-east,kind-opscart-prod-central
```

Then, from another shell, check all nine comparisons through its pages and CSV
exports against `expected/` (profile `full`):

```sh
OPSCART_COMPARE_LAB_URL=http://127.0.0.1:18110 OPSCART_COMPARE_LAB_AUTH='review:<the password>' \
  go test ./cmd/opscart-dashboard -run CompareLaboratory -count=1 -v
```

## Topology

| Cluster | Namespace | Workloads | Authored ConfigMaps |
|---|---|---|---|
| `opscart-nonprod` | `dev-orders`, `qe-orders`, `e2e-orders` | 30 each | 25 each |
| `opscart-nonprod` | `payments`, `lab-matching` | 4 each | 0 |
| `opscart-nonprod` | `lab-empty` | 0 | 0 |
| `opscart-prod-east`, `opscart-prod-central` | `orders` | 30 each | 25 each |
| | `payments` | 4 each | 0 |
| | `lab-runtime` | 3 each | 1 each |

In total 12 namespaces, 172 workloads and 127 authored ConfigMaps.
`kube-root-ca.crt`, which Kubernetes adds to every namespace, is not counted.
The primary namespaces also hold 3 Secrets and 4 headless Services each.

## Layout

| Path | Content |
|---|---|
| `clusters/` | Kind configuration per cluster |
| `base/workloads/` | `common` (W01–W28 as the reference declares them), `reference` (W29, W30), `target` (W31, W32 and every difference) |
| `base/config/` | ConfigMaps, Secrets and Services: `common`, and each side's variants |
| `overlays/` | One per primary namespace |
| `scenarios/` | Payments, matching and runtime |
| `expected/` | Expected results |
| `runner/` | Compares live snapshots with the expectations |
| `scripts/` | `lab.sh` and its safety checks |

DEV and East are built from the reference side, QE and Central from the target
side, so COMP-01 and COMP-02 differ in the same way by construction. E2E is the
target side with `e2e-` before each workload name.

## Measured footprint

One run on the machine above, with the node image and `busybox` download
included where they were not yet local. Times and use vary.

| Measure | Value |
|---|---|
| Create one cluster | 30–40 s; two at once 35 s |
| Deploy `full` | 13 s the first time, 5 s repeated |
| Compared kinds current after starting acquisition | about 0.1 s per cluster (polled every 0.1 s) |
| One comparison | under 1 ms |
| `verify --profile full` | about 40 s, most of it the runtime deadlines and the Go build |
| Node memory | 660–690 MiB each, about 2 GiB in all |
| Node CPU when idle | 12–20 % of one core each |
| Disk | free space fell by about 9 GB over the first setup |

## Expected results

`expected/comparisons.json` holds each comparison's counts, and
`expected/*.rows.json` each row: pairing, configuration, the exact differences,
health and both sides' states. They transcribe the laboratory's design. Do not
regenerate them from engine output; when the two disagree, find out which is
wrong.

| ID | Reference → target | Rows | Result |
|---|---|---|---|
| COMP-01 | DEV → QE | 32 | 18 match, 10 different, 2 + 2 one-sided |
| COMP-02 | East → Central `orders` | 32 | as COMP-01 |
| PAY-01 | nonprod → East `payments` | 4 | 2 match, 2 different (image tag, scaling mode) |
| PAY-02 | East → Central `payments` | 4 | 3 match, 1 different (liveness path) |
| E2E-01 | QE → E2E | 60 | 30 + 30 one-sided, as names differ |
| EMPTY-01 | DEV → `lab-empty` | 30 | all reference-only |
| NONE-01 | DEV → a namespace that does not exist | 30 | all not comparable |
| MATCH-01 | `payments` → `lab-matching` | 8 | 4 + 4 one-sided |
| RT-01 | East → Central `lab-runtime` | 3 | all match; two differ in health |

### Changed workloads of COMP-01 and COMP-02

| Workload | Field |
|---|---|
| `checkout-service` | `image.tag` |
| `payment-service` | `scaling.replicas` (1 and 2, both running) |
| `payment-validator` | `resources.requests.cpu` |
| `inventory-service` | `resources.limits.memory` (the request stays equal) |
| `inventory-reservation` | `probe.http_path` |
| `pricing-service` | `env.value`, protected |
| `discount-service` | `env_from.source` |
| `notification-service` | `env.secret_name` |
| `email-service` | `strategy.type` |
| `document-service` | `image.tag` of init container `migrate` |

The names follow the laboratory specification; the engine's own fixture
(`pkg/compare/aggregate_test.go`) calls its cases `drift-*`, uses the same field
identifiers, and spreads its matches over the three kinds differently.

### Runtime scenarios

Both clusters run identical specifications in `lab-runtime`.

| Workload | East | Central | Cause |
|---|---|---|---|
| `health-demo` | `ready` | `down` | `runtime-config` key `health-ready` fails the readiness probe |
| `restart-demo` | `ready` | `down` | `startup-mode=fail` exits with an error; the Pod crash loops with back-off |
| `image-digest-demo` | `ready` | `ready` | Same tag, different locally built content |

The first two report `down` once their 30-second progress deadline passes.
`restart-demo` has a readiness probe in both clusters, so that a crashing
container never counts as ready and the deadline is reached on every run.

## What live objects show that fixtures do not

- The API server rewrites `1000m` to `1`, `1024Mi` to `1Gi` and `0.5` to
  `500m` before the engine reads them. Of the notation cases only W04 (`1Gi` and
  `1073741824`) still differs in text. `pkg/compare` tests cover the others.
- It fills Deployment, probe and pull-policy defaults, so W11 compares an
  omitted setting with a written one that is equal only after defaulting.
- It does not fill `serviceAccountName` in a template. The engine treats the
  omitted name and `default` as equal.

## Limitations and later phases

- ConfigMap contents are not compared. `expected/configmaps.json` records the
  26 rows a later comparison should give: 16 matching, 8 different, 1
  reference-only and 1 target-only.
- Workload name mapping does not exist. E2E-01 and `lab-matching` are ready for
  it: mapping `e2e-` should pair 30 workloads, and `orders-blue` and
  `orders-green` share a label that should make `orders` ambiguous.
- Image digests are not compared. The runner only shows that RT03's two clusters
  run different content.
- No metrics-server is installed. HPA association is configuration and needs
  none; the autoscaler reports unknown metrics.
- The runner reads a snapshot once per cluster. It does not test stale,
  recovering or partial evidence.
