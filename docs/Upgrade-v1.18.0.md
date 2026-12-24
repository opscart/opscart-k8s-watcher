# Upgrading to v1.18.0

This page lists the behavior changes an operator upgrading from v1.17.0 should
check. No database migration is needed and no Kubernetes permission is added.

## Defaults that changed

### Dashboard pricing is off by default

The dashboard makes no external pricing requests and shows no cost, pricing or
savings. Helm `pricing.source` and the raw manifest's `OPSCART_PRICING_SOURCE`
now default to `none`; v1.17.0 used `auto`.

To opt in, set one of `auto`, `embedded` (both query the public Azure Retail
Prices API for Azure nodes) or `aws-api` (AWS Price List API):

```bash
helm upgrade opscart-watcher ./helm/opscart-watcher \
  --namespace opscart-system --reuse-values \
  --set pricing.source=auto
```

For a raw-manifest install, change the `OPSCART_PRICING_SOURCE` value in
`deploy/dashboard.yaml` and re-apply it. A standalone dashboard accepts
`--pricing-source`. The `opscart-scan` CLI is unchanged and keeps its own
`--pricing-source` default.

### AI log transmission is off by default

`logs.transmission` (`OPSCART_AI_LOG_TRANSMISSION`) is a separate setting from
AI enablement and defaults to `"off"`. An upgrade does not infer sharing
permission from earlier settings, so an installation that sent log-derived
data to a provider in v1.17.0 sends none until you choose a mode:

| Mode | What may reach the provider |
|------|-----------------------------|
| `"off"` (default) | No log-derived data |
| `"signals"` | Structured signals only (fixed categories and counts), through operator-initiated refinement |
| `"excerpts"` | Also bounded, sanitized log excerpts in incident investigations, when `ai.incidentEvidence=true` and `logs.enabled=true` |

Signals are fixed categories and counts derived from a log read; excerpts are
sanitized log text. Quote the Helm value (`logs.transmission: "signals"`).
Restart the dashboard after a change. Previewing evidence makes no provider
request and shows exactly what a request would contain. See
[AI investigation](AI-Investigation.md).

### Local log viewing is independent of AI sharing

Viewing container logs in the dashboard is controlled only by `logs.enabled`
(`OPSCART_LOGS_ENABLED`), its RBAC and authentication. It works with AI
disabled and with transmission `"off"`. Setting transmission never enables log
viewing, and no transmission mode shares logs when `logs.enabled=false`.

## Log viewing in Helm and the raw manifest

Local container log viewing is on by default for every installation method,
so both now add a cluster-wide permission to the `opscart-watcher` ClusterRole:

```yaml
- apiGroups: [""]
  resources: ["pods/log"]
  verbs: ["get"]
```

It is read-only: no `exec`, `attach`, write, update or delete access. Sending
logs to an AI provider remains off by default.

| | Helm chart | `deploy/dashboard.yaml` |
|---|---|---|
| Log viewing | On: `logs.enabled=true` | On: `OPSCART_LOGS_ENABLED=true` |
| Permission | `get` on `pods/log` | `get` on `pods/log` |
| Disable | `--set logs.enabled=false` (also removes the permission) | Set `OPSCART_LOGS_ENABLED` to `"false"` and delete the `pods/log` rule, then re-apply |

Application logs can contain sensitive data; disable log access where
dashboard users should not read them. The raw manifest's container also sets
`allowPrivilegeEscalation: false` and drops all capabilities, matching the
chart; it still runs as UID 65534.

## Navigation changes

- **Resource Hygiene** is the new name of the former Optimizations page. It is
  served at `/waste` and presents read-only observations, not savings.
- **Capacity Simulation** is the third tab of **Nodes**
  (`/infrastructure?tab=capacity`). See [Capacity Simulation](Capacity-Simulation.md).

Existing bookmarks keep working: `/optimizations` redirects to `/waste` and
`/node-optimization` redirects to the Nodes Capacity Simulation tab, each
preserving the query string.

## Existing databases

The SQLite schema version is unchanged (5), so a v1.17.0 database opens
without migration and its incident history is kept.

## Legacy JSON pricing limitations

Public JSON fields were not renamed or removed. With pricing `none`, these
endpoints still return `0` for the cost field and carry no flag saying pricing
is disabled, so a consumer cannot tell disabled pricing from a real zero:

- `/refresh`: `total_monthly_cost`
- `/api/overview`: `total_monthly_cost`
- `/api/summary`: `monthly_cost`

`/api/report` does distinguish the cases: its pricing source reads
`Pricing disabled` and per-pool entries report `pricing_available: false`.
Integrations that read cost from the endpoints above should check
`/api/report` or the configured pricing source before trusting a zero.

## Not available in v1.18.0

The internal readiness investigation engine (see
[Investigation episode identity](Investigation-Episode-Identity.md)) has no
production caller in this release and exposes no page, route or setting. The
capabilities you can use are the Evidence page, optional AI Analysis, and
operator-initiated log viewing and evidence sharing.
