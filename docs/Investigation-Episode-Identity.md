# Investigation episode identity

> **Internal design note. Not an available feature.** The bounded
> readiness investigation described here has no production caller: no route,
> scan or background task starts it, and the dashboard exposes no page or
> setting for it. It is separate from OpsCart Intelligence, the local diagnosis
> on the Evidence page, which operators can use (see
> [Dashboard features](Dashboard-Features.md#operational-triage)). This
> document records the rules the internal executor enforces so they are fixed
> before any caller is added.

A local readiness investigation, once a caller exists, reads only for the
incident episode it was started for, in the cluster it was started for. This
document states how that identity is established, where it cannot be, and the
planned durable design. Code: `pkg/store/incident_episode.go`,
`cmd/opscart-dashboard/investigation_readiness_episode.go`.

## Current rules

- **Cluster key.** Incidents are stored under the raw dashboard context: the
  `--cluster`/`--clusters` name, the `--clusters-config` alias, or `""` for the
  unnamed context. The episode lookup uses the same key and never substitutes
  another cluster, a display label or a kubeconfig context name. A context
  that is no longer configured has no episode.
- **Episode.** It is identified by the record's first detection and the number of genuine
  `REOPENED` events, the same count the Incidents registry shows. An absorbed
  flap (reappearing within 15 minutes) is the same episode.
- **History completeness.** The count is trusted only when the journal is
  exactly what the writer produces: one `DETECTED` event at first detection,
  nothing earlier, and resolutions and reopens alternating in time and equal in
  number. In addition, a scan snapshot of the same cluster key must still be
  stored at or before first detection. Retention deletes an active incident's
  old events and the cluster's old snapshots with the same cutoff in one
  transaction, so such a snapshot proves no event of the incident was pruned.
  The retained `DETECTED` event proves nothing, because pruning keeps it at any age.
- **Fixed outcomes.** `episode_changed`, `episode_unavailable`,
  `episode_history_incomplete`, `episode_ambiguous`,
  `cluster_identity_ambiguous`, `episode_lookup_failed`. Store errors are never
  shown.

## Known limits (fail closed)

- **The unnamed context is never investigable.** `""` means whatever the kubeconfig current
  context, or the in-cluster service account, pointed at when each record was
  written. The store records nothing about the physical cluster. After a
  context switch and restart, or an `opscart-scan` run against another cluster
  with the same key, one record continues across clusters. Use a named context
  to investigate. Viewing `""` history is unaffected.
- **A named context is trusted as the operator's declaration of one cluster.** If
  its kubeconfig entry is re-pointed at another cluster, the same continuation
  can happen.
- **When retention is enabled, an incident older than the retention window is
  unverifiable once a prune has run.** So is an incident first detected without
  an older retained snapshot: one written by `opscart-scan`, which records no
  snapshots, or one whose first scan failed to store its snapshot.
- **Some records predate the event journal or have inconsistent journals.**
  This includes journals left by a clock that moved backwards. These are unverifiable.

## Planned: stable cluster identity

1. Add a `cluster_identities(cluster_key, identity, bound_at)` table and a
   nullable `incidents.cluster_identity` column, using additive migrations only.
2. The acquisition owner, which already holds the cluster's client, reads a stable
   identity once per connection. The preferred identity is the `kube-system`
   namespace UID. The fallback is a digest of the API server CA and host. The
   episode lookup itself makes no Kubernetes request.
3. On first bind the identity is stored for the key. On a mismatch, scans keep
   being viewable, but new incident writes are stamped with the new identity
   and never continue a record of another identity.
4. The investigation compares the current acquisition identity with the
   record's stamp. `NULL` (legacy) or a different identity gives
   `cluster_identity_ambiguous`. This makes `""` and re-pointed named contexts
   provable or refused.

## Planned: durable episode generation

1. Add nullable `incidents.episode_generation` and `incidents.episode_started_at`
   columns, again as an additive migration.
2. `UpsertIncidents` sets generation 0 and the start time on insert. On a genuine reopen it
   increments the generation and sets the start, in the same transaction as the
   `REOPENED` event. An absorbed flap changes neither.
3. Retention never touches the incident row, so the episode survives event
   pruning. The identity becomes (record, generation, start), and the snapshot
   watermark is no longer required.
4. Legacy rows are backfilled at migration time only when the current
   completeness rules prove the count. Rows that cannot be proven stay `NULL`
   and remain unverifiable until their next genuine reopen starts a known
   episode.
5. A journal that still holds every event must agree with the generation.
   Disagreement is `episode_history_incomplete`.
