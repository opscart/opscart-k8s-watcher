# Persistence instructions

Adds to the [root AGENTS.md](../../AGENTS.md). The database holds users' incident
history.

## Schema and migration

- `schemaVersion` in `sqlite.go` is recorded in `PRAGMA user_version`. A schema
  change bumps it and teaches `migrateSchema` the step. Use this mechanism only.
- Migration runs in a transaction and is safe to repeat. A database newer than the
  binary is refused.
- Prefer additive, nullable changes. Preserve existing data, do not overload a
  column to avoid migrating, and do not drop legacy columns in unrelated work.
- Add migration coverage unless existing migration tests already prove it.

## Incident identity and lifecycle

- A fingerprint identifies an incident within one cluster key. Never fall back to
  another cluster or pick among several candidates.
- Resolution needs continuous absence from trustworthy evidence for a wall-clock
  period, from the first observed absence. Keep that persisted, so restarts do not
  reset it. A reappearance inside the flap window is not a new episode.
- Episode identity rules and their limits:
  [docs/Investigation-Episode-Identity.md](../../docs/Investigation-Episode-Identity.md).
  Unverifiable history is never treated as new or unchanged.
- Do not change resolution behavior as a side effect of other work.

## Retention and concurrency

- Pruning deletes an active incident's old events and the cluster's old snapshots
  together; episode verification depends on that.
- SQLite uses WAL and a single connection. Keep transactions short, and note that
  the CLI may write to the same database.
- Do not store secrets, environment values, log bodies or extracted failure
  reasons.

## Validation

Run `pkg/store` tests, including migration from an older database, and `-race` for
concurrency changes. Never test against the user's `opscart.db`.
