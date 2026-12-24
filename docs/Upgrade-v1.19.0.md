# Upgrading to v1.19.0

This page lists what an operator upgrading from v1.18.0 should check. No
configuration change is required. There is no database migration, no new
Kubernetes permission and no changed configuration default. If you are
upgrading from v1.17.0 or earlier, read the
[v1.18.0 notes](Upgrade-v1.18.0.md) first.

## What is new

- **OpsCart Intelligence** diagnoses workload failures locally on the Evidence
  page and can analyze one container run's logs on request. See
  [Dashboard features](Dashboard-Features.md#operational-triage).
- **All Clusters War Room** shows findings from every reporting cluster in one
  queue. See [Multi-cluster setup](Multi-Cluster.md#all-clusters-war-room).
- **Page sizes** of 10, 25, 50 and 100 rows in War Room and Incidents.

## Upgrade

Back up the database volume if you need to keep incident history.

For Helm, use the chart from the release:

```bash
git fetch --tags
git checkout v1.19.0
helm upgrade opscart-watcher ./helm/opscart-watcher \
  --namespace opscart-system --reset-then-reuse-values
```

`--reset-then-reuse-values` needs Helm 3.14 or later. It takes the new chart
defaults, including the image tag, and keeps the values you set. With
`--reuse-values`, Helm keeps the previous image tag, so also pass
`--set image.tag=v1.19.0`. If you pin `image.tag`, update it yourself.

For the raw manifest, re-apply `deploy/dashboard.yaml` from the release. Carry
over any changes you made to it, such as disabled log access.

Then confirm that each cluster is **Reporting** and that incident history is
present.

## Configuration

No setting was added, renamed or removed. These settings keep their v1.18.0
defaults:

| Setting | Default | In v1.19.0 |
|---|---|---|
| `OPSCART_LOGS_ENABLED` (`logs.enabled`) | `true` | Now also permits **Analyze logs locally** |
| `OPSCART_AI_LOG_TRANSMISSION` (`logs.transmission`) | `off` | Unchanged |
| `OPSCART_AI_INCIDENT_EVIDENCE` (`ai.incidentEvidence`) | `false` | Unchanged |

See [how the settings combine](AI-Investigation.md#how-the-settings-combine).

## Privacy considerations

- **Local log analysis is available wherever log access is on.** An operator
  must request each analysis. It reads one container run, at most 200 lines
  and 256 KiB, under the existing `pods/log` permission. It stores no log
  content and does not itself start an AI provider request.
- **The diagnosis can quote the application.** The Evidence page may show the
  failure reason an application reported, after sanitization. Users who
  should not see application output should not have access to a dashboard with
  log access enabled.
- **Sanitization is best effort.** It was strengthened in this release, but it
  does not guarantee complete credential removal. If you allow signals or
  excerpts, operators must still review outgoing evidence before sending it.
- **To turn off all log reads,** set Helm `logs.enabled=false`, or follow the
  [raw manifest steps](Upgrade-v1.18.0.md#log-viewing-in-helm-and-the-raw-manifest).
  Diagnosis from Kubernetes evidence still works.

## Behavior changes

### Incident identity for standalone Pods

A Pod with no controller, or with controller references that cannot be
trusted, is now tracked by its exact name. Previously its name could be
shortened, which could merge unrelated Pods into one record.

Existing records are not renamed or merged. An affected Pod starts a new
record on its first scan after the upgrade, and its earlier record resolves
once it is no longer observed. The investigation page notes earlier
name-grouped history as unverified. Incidents for Pods managed by a
Deployment, StatefulSet, DaemonSet or Job keep their identity and history.
`opscart-scan` applies the same rule.

### Finding classification

- A restarting container observed between two runs is now reported as a
  critical finding, so the result does not depend on when the scan happened.
- A probe failure is no longer inferred from the restart count of a container
  that has no probe configured.

Finding counts can change slightly after the upgrade for these reasons.

### War Room

With several clusters configured, choosing **All clusters** in War Room opens
the combined queue. In Fleet overview it still opens Fleet overview. Existing
single-cluster links keep working.

### AI results

For incident-evidence requests, OpsCart now withholds advice and removes
causal claims that its local checks find unsupported by the evidence. As
before, results are cached in memory only and do not survive the restart.

## Compatibility

| Area | v1.19.0 |
|---|---|
| Database | SQLite schema version 5, unchanged from v1.18.0 |
| Kubernetes access | ClusterRole unchanged and read-only |
| Helm values | Unchanged |

## Not included

The internal readiness investigation engine (see
[Investigation episode identity](Investigation-Episode-Identity.md)) still has
no page, route or setting. OpsCart does not run recommended actions.
