# Cost Intelligence

> **Dashboard presentation.** The OpsCart dashboard no longer presents cost,
> pricing or savings pages. Cost analysis remains available through the
> `opscart-scan` CLI and the backend, and the dashboard API keeps its existing
> cost fields for compatibility. Descriptions below of a dashboard "Cost page"
> refer to earlier dashboard releases.

OpsCart estimates Kubernetes worker-node compute costs from node metadata and
allocates the priced total across namespaces and workloads. The figures use
public/list pricing and are not invoice or billing data.

For an AKS cluster, OpsCart can also show the cluster's actual Azure billing
total alongside this estimate — a separate, disabled-by-default feature. See
[Azure Billing](08-Azure-Billing.md).

## Provider and pricing support

| Provider | Detection evidence | Pricing source | Initial coverage |
|---|---|---|---|
| Azure | `spec.providerID` starts with `azure://` | Azure | `spec.providerID` starts with `azure://` | Azure Retail Prices API | Compatible Azure worker VM SKUs; catalog entries may also provide Spot and RI data |
| AWS | `spec.providerID` starts with `aws://` | Optional AWS Price List Query API | EC2 Linux, shared-tenancy, no-preinstalled-software On-Demand compute in USD |
| Unknown | No supported providerID evidence | None | Pricing unavailable |
| Mixed | More than one detected provider | Provider-specific | Only nodes resolved by their own provider are included |

Provider detection also reads the standard instance-type, region, and zone
labels. EKS node groups and capacity types come from
`eks.amazonaws.com/nodegroup` and `eks.amazonaws.com/capacityType`.

## Configuration

The dashboard defaults to `--pricing-source=none` (no external pricing request;
pools report pricing as unavailable). Existing dashboard installations that
relied on automatic Azure pricing must opt in with `--pricing-source=auto`
(Helm: `pricing.source=auto`). `opscart-scan cloud-costs` keeps `auto` as its
default. Both support:

| CLI flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--cloud-provider=auto\|azure\|aws` | `OPSCART_CLOUD_PROVIDER` | `auto` | Use detected provider evidence or an explicit development override |
| `--pricing-source=auto\|embedded\|aws-api` (dashboard also `none`) | `OPSCART_PRICING_SOURCE` | CLI `auto`; dashboard `none` | Enable the applicable pricing backend |
| `--region=<region>` | — | Node label | Override the region used by the effective provider |

For Azure nodes, `auto` and `embedded` behave identically: both query the public
Azure Retail Prices API for an exact Linux Consumption price in the detected
region, so **both can initiate external requests to `prices.azure.com`**. The
name `embedded` is historical. Successful lookups are cached for 24 hours per
SKU, region, OS and capacity type; failed or unmatched lookups are not cached
and are retried on later passes. The CLI default is `auto`, so CLI cost
commands on Azure clusters make these requests. The dashboard default is `none`,
and **only `none` guarantees that the dashboard makes no pricing requests**.
AWS pricing remains disabled unless `aws-api` is explicitly selected.

The Azure Retail Prices API does not require Azure credentials. AWS queries
occur only when `aws-api` is explicitly selected. A manual AWS provider override does not
bypass this opt-in.

Provider mode defaults to `auto`: Azure and AWS providerIDs are detected,
whereas Minikube and unsupported providers remain Unknown. OpsCart never uses
Azure prices as an Unknown-provider fallback.

## Azure pricing
### Azure price resolution

OpsCart resolves Azure worker-node prices only from the public Azure Retail
Prices API. The bundled VM catalog in `pkg/analyzer` is not consulted when
pricing nodes: static catalog values never become dollar figures.

```text
Azure node (auto or embedded mode)
    │
    ▼
Azure Retail Prices API (exact Linux Consumption price, detected region)
    │
 ┌──┴───┐
found   not found / error
 │       │
 ▼       ▼
Node-pool   Pricing unavailable
estimate    for that pool
```

The lookup selects an exact Linux, regular On-Demand Consumption hourly price
by VM SKU and region. It requires outbound access to `prices.azure.com` but no
Azure credentials. Spot pricing is not integrated and Spot nodes stay
unavailable. API-resolved prices carry no Spot or reservation savings.

## Optional AWS public pricing

AWS pricing uses the AWS SDK for Go v2 and the Price List Query API
`GetProducts` operation. The workload identity needs this IAM action:

```json
{
  "Effect": "Allow",
  "Action": "pricing:GetProducts",
  "Resource": "*"
}
```

Authentication uses the AWS SDK default credential chain. On EKS, use EKS Pod
Identity or IAM Roles for Service Accounts (IRSA); do not put access keys in
dashboard or Helm values. The workload also needs outbound HTTPS connectivity
to the AWS Pricing API. Successful price resolutions are cached in memory for
24 hours.

AWS queries require a real EC2 instance type and AWS region, either from the
standard Kubernetes labels or an explicit region override. Authorization
failures, network failures, missing metadata, and ambiguous API results leave
pricing unavailable with a warning.

Spot capacity is detected and displayed but is not priced as On-Demand. Until
EC2 Spot pricing is not integrated. Spot cost is shown as Not calculated and
excluded from the estimate.

## Coverage, allocation, and scope

Coverage reports matched nodes against total nodes. With partial coverage, the
compute total includes only resolved nodes and explicitly warns that unmatched
nodes were excluded.

Namespace and workload figures allocate that worker-node total using the
existing weighted average of CPU and memory requests. They are allocated
estimates, not charges obtained from an invoice.

The initial scope is worker-node compute only. It excludes control-plane
charges, disks and snapshots, load balancers, NAT gateways, data transfer,
monitoring, security services, support, taxes, negotiated or account-specific
discounts, and other managed-service costs. AWS estimates also exclude Savings
Plans and Reserved Instance commitments.

## Minikube Azure demonstration

Manual override is intended for local development and demonstrations. To show
Azure pricing on Minikube, explicitly label the local node with a real
Azure SKU and region, then select Azure:

```bash
kubectl label node minikube node.kubernetes.io/instance-type=Standard_D4s_v3 --overwrite
kubectl label node minikube topology.kubernetes.io/region=eastus2 --overwrite

OPSCART_CLOUD_PROVIDER=azure ./opscart-dashboard
# or:
./opscart-dashboard --cloud-provider=azure --region=eastus2
```

The report prominently records detected provider `unknown`, effective provider
`azure`, detection mode `manual`, and a warning that Azure was not detected.

Clean up the development labels after the demonstration:

```bash
kubectl label node minikube node.kubernetes.io/instance-type-
kubectl label node minikube topology.kubernetes.io/region-
```

Do not relabel real cloud nodes. Provider and topology labels on managed
clusters are authoritative infrastructure metadata; changing them can break
scheduling and other controllers.

## Troubleshooting

### Provider is Unknown

Inspect `spec.providerID`:

```bash
kubectl get nodes -o custom-columns=NAME:.metadata.name,PROVIDER:.spec.providerID
```

Unknown is expected for Minikube, local clusters, and unsupported providers.
Use a manual provider override only for an intentional development
demonstration.

### Pricing says Not calculated

Check the instance type, region, and capacity type:

```bash
kubectl get nodes -L node.kubernetes.io/instance-type,topology.kubernetes.io/region,eks.amazonaws.com/capacityType
```

For Azure, confirm the node reports a real Azure VM SKU and region. OpsCart
queries the Azure Retail Prices API for an exact Linux On-Demand price; confirm
outbound access to `prices.azure.com`.

For AWS, select `--pricing-source=aws-api`, confirm the EC2 instance type and
region, allow `pricing:GetProducts`, and verify AWS Pricing API connectivity.