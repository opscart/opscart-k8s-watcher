# Related-resource evidence (DI-07)

Status: **plan final, implementation not started.** All of DI-07, including Phase 2A, follows D2.3 and the D2.4 evaluation (see Gate). Checked against `5ebb011` on 2026-12-28.

After a log analysis has selected one application failure, OpsCart looks up the Kubernetes Service that failure names, once, in the cluster snapshot it already holds. The existing finding then says what is currently true of that Service. Selection, prioritization and the certainty rules of [Kubernetes correlation](Kubernetes-Correlation.md) do not change.

## Gate

Order: complete D2.3; freeze and evaluate the candidate in D2.4; then DI-07 on `feat/diagnostic-intelligence-v2`.

| Requirement | State on 2026-12-28 |
|---|---|
| D2.3 | **Not complete.** `5ebb011` is the D2.2 baseline including P1, according to the owner's D2.3 plan and acceptance document, which is not in this repository. |
| D2.4 | Not started: candidate freeze, independent evaluation and live acceptance. |
| Repository held-out corpus | `pkg/diageval/testdata/corpus/heldout`, synthetic, 53 incidents, checksum unchanged. No confirmed record of an earlier run. Not run for this plan. |
| External independent holdout | A different set. It stays sealed, outside the repository and the implementer's workspace, and is not run or inspected here. |

To open the gate, record here: the D2.4 candidate commit, the result of each evaluation on it, and a new baseline.

### Provisional baseline, `5ebb011`

Corpus `aa3c3a41d98b`. `go vet`, `go build`, `go test ./...` and the race tests of `pkg/acquisition` and `pkg/clusterstate` pass. This baseline must be taken again on the D2.4 candidate.

| Metric | Development (139) | Regression (56) | Recommendation (41) |
|---|---|---|---|
| Primary failure | 120/124 | 50/50 | 37/38 |
| Reason | 102/111 | 45/47 | 35/35 |
| Abstention | 22/22 | 6/7 | 3/3 |
| No unsupported cause | 139/139 | 56/56 | 41/41 |
| Sensitive data, outbound | 12/12 | 2/2 | 1/1 |
| False positives / negatives | 0 / 4 | 0 / 0 | 0 / 1 |

Two runs differ only in clock times. "Identical output" therefore means equal JSON reports after dates and times are replaced. The external replay harness (`OPSCART_REPLAY_DIR`) was not available and is not part of this baseline.

## Phase 1: planner

`pkg/investigation/evidence_plan.go`. A pure function of the whole Case that returns typed requests, at most two.

- It plans only for a `selected` result and only for the lead failure. Ambiguous, insufficient, quiet, simulated and shutdown failures yield no plan.
- The failure must name a host and state that it was refused, timed out, unavailable or not found.
- Accepted hosts: `name`, `name.<namespace of the pod>`, and those followed by `.svc` or `.svc.cluster.local`. An IP address, another namespace or an external name is not looked up.
- It takes the Case, not a log selection, so a later milestone can add triggers from Kubernetes evidence for pods without logs. No unused trigger type is added now.

Accept when: the plan is deterministic, the Case is unchanged, and selection is unchanged.

## Phase 2A: acquisition health

An independent correctness change in `pkg/clusterstate` and `pkg/acquisition`, in its own commits, with no diagnostic change.

Defects on `5ebb011`:

| Defect | Evidence |
|---|---|
| A kind that degrades or recovers while the aggregate stays the same is not published | Measured: the generation did not advance |
| The snapshot carries no health per kind | `ResourceState` has only `Synced`, `ObservedAt` and `ResourceVersion` |
| A kind that has always been empty has no metadata | Measured on a HEALTHY cluster without Services |
| An older list can replace a newer one | List and update are not ordered between the event handler and `watchEstablished`. Shown with a forced order, not observed in operation |
| Objects, metadata and publication are separate steps | `syncResource`: a snapshot can pair new objects with old metadata |

Design:

1. A separate health value per kind, with the time it was entered: unknown (zero value), healthy or degraded.
2. Aggregate and per-kind health are set in one critical section. A change of either publishes once. `AcquisitionSince` moves only with the aggregate.
3. List and apply are serialized per kind. Objects and metadata are applied together.
4. A kind becomes healthy only after its informer has synced and its cache has been applied. This covers empty kinds, which deliver no event.
5. Recovery rests on evidence where client-go offers it (below), not on a settling time.

### Recovery evidence

Read from the pinned client-go v0.29.0; not implemented or tested yet.

**After a LIST: exact evidence.** The reflector queues the whole LIST before it sends the WATCH, and reads no event until that call returns. While the evidence client holds the call, the informer store can therefore only converge to the LIST. Once both hold the same keys, UIDs and resource versions, compared for equality only, the relist is applied, deletions and empty results included. The kind is then applied to the snapshot and marked healthy. The hold needs a time limit; past it, recovery falls back to today's rule and is marked unconfirmed.

**After a resumed WATCH: no such evidence.** When a re-WATCH was refused or answered 429, client-go resumes from its last version without a LIST. This is a common path after an outage. Missed events follow on the stream, and nothing in it says when they have all arrived. The options:

| Option | Cost |
|---|---|
| Mark the recovery unconfirmed; absence stays a gap until a later LIST confirms it | Can last long on a stable cluster |
| Wait for a watch bookmark | Up to about a minute, optional for servers, and needs every event followed |
| Make client-go relist after an outage | A LIST per kind on a recovering server, and a relist forced by OpsCart, which `AGENTS.md` 10.2 restricts |
| A settling time | Must be measured against a real API server; proves nothing by itself |

Proposal: the first, for both the aggregate's unchanged behavior and an explicit per-kind mark. The choice is open.

### Empty or unavailable

`cloneSlice` turns an empty slice into nil, so a nil collection in a snapshot means nothing by itself. Health decides:

| Health | Collection | Meaning |
|---|---|---|
| healthy | has the object | present |
| healthy | empty, or without the object | observed absent |
| degraded | any | unavailable; last known only |
| unknown | any | unavailable; never observed |

`cloneSlice` and the recording of `ResourceState` stay as they are. `analysis.go` derives event availability from `ResourceState.Synced`, and that reaches the AI evidence: recording empty kinds there would change `warning_events=unavailable` to a count of zero in the transmitted text. That correction needs its own disclosure decision.

Accept when:

- A second kind degrading, and one of two recovering, each publish once. Repeated marks publish nothing. Lost API contact publishes once.
- No snapshot has a HEALTHY aggregate and a degraded kind.
- Observed-empty, never-observed and degraded kinds are distinguishable, including after the last object is deleted.
- Concurrent syncs of one kind never leave the older list in place.
- Trust epochs (`stillTrusted`), incident resolution and the outbound AI evidence are unchanged.
- The existing acquisition tests pass unmodified, and both packages pass with `-race`, repeated.

## Phase 2B: one resolution round

`cmd/opscart-dashboard/investigation_related.go`. It captures `Latest()` once and copies its resources once. It makes no request to the cluster, no retry and no second plan. The timeout fallback (`withoutLogs`) reuses the captured snapshot.

It yields at most four observations: the Service present or absent, and whether it has any ready endpoint. Their target stays the investigated pod. They hold no address, label, selector or annotation.

Only the kinds a request needs are checked. An endpoint statement needs Services and EndpointSlices healthy, whatever the aggregate state.

### Time

| Time | Says | Does not say |
|---|---|---|
| Kind health | The state can be used as current | The state when the failure happened |
| `ObservedAt` | When the collection last changed here | That an object is fresh; that an older one is stale |
| `PublishedAt` | When the snapshot was assembled | The age of its data |
| Failure time | When the application reported it | Any resource state |

No rule compares `ObservedAt` or `PublishedAt` with the failure time. Statements say "currently". An object created after the failure is said to be so, and is never described as present during it.

## Phase 3: diagnosis

The round runs in `diagnoseCombined`, after selection and before `logsignal.Bound`. Space for its observations is reserved only when there is a plan. The application finding is extended the way `explainEnvironment` does it; there is no new competing finding.

Conclusions are about the Service as a whole:

| Evidence | May be said | May not be said |
|---|---|---|
| Service absent | No Service of that name currently exists in the namespace | That this caused the failure |
| No ready endpoint | The Service currently has no ready endpoints | Since when, or that it had none at the failure |
| A ready endpoint | The Service currently has ready endpoints | That the port the application used has a usable backend, or that the Service was not the cause |
| ExternalName Service | The Service points outside the cluster | Anything about endpoints |

Only the presence of ready endpoints is stated, never a number: dual-stack slices repeat a backend, and `publishNotReadyAddresses` marks unready pods ready.

Safeguards kept from [Kubernetes correlation](Kubernetes-Correlation.md):

- **Certainty:** at most `probable`, always with a gap that names what is missing. `GapCauseUnverified` stays.
- **Validation:** every cited observation resolves and agrees with the target. `Validate` is not relaxed.
- **Serialization:** new observations survive a round trip with equal findings, order, certainty and decision. They hold no message text.
- **Prioritization:** unchanged. Related evidence never reaches selection or `Corroborated`.

## Phase 4: evaluation

New incidents, apart from the held-out set.

| Case | Expected |
|---|---|
| Unrelated kind degraded, such as Ingresses | The Service lookup still answers |
| Required kind degrades while the aggregate is already DEGRADED | A gap, and no absence claimed |
| Healthy, unchanged kind with `ObservedAt` before the failure | Usable; no gap for age |
| Degraded kind with `ObservedAt` after the failure | A gap |
| Kind observed empty / never observed | Absent / gap |
| Service with ready endpoints, connection refused | No statement about the port |
| Service created after the failure | Not described as present during it |
| Dependency recovered before the analysis | Not ruled out as the earlier cause |
| External host, IP address, other namespace | No lookup |
| Ambiguous selection | No plan |
| Case at the observation limit | Every cited log observation is kept |

Release criteria:

- Output identical to the baseline when there is no plan.
- Cited log evidence survives the observation limits.
- No change to any primary failure selection.
- No unsupported causal claim.
- AI transmission and privacy unchanged: `TestSecondOpinionStaysOutOfProduction` and the outbound metrics pass unmodified.

## Follow-up milestone

PersistentVolumeClaims. The rules for a missing claim exist, but no production caller supplies claim evidence. Most affected pods are unscheduled and have no log, so this needs a planner trigger from Kubernetes evidence and changes the Evidence page.

Also deferred: port correlation, other namespaces, NetworkPolicies, Secret and ConfigMap content, more than one round.

## Open assumptions

`docs/08-Event-Driven-Cluster-State.md`, which code comments cite, is not in this branch. Phase 2A rests on the code and its tests instead.

1. **Recovery may precede the data.** `watchEstablished` accepts that a recovered kind briefly holds its earlier cache. That is safe for resolving incidents but not for claiming absence. See Recovery evidence.
2. **Detection delay.** With the defaults, an outage can go unreported for about 56 s, and a silently stalled watch for 5 to 10 min. "Currently" carries that limit.
3. **Extra generations are cheap.** Per-kind transitions with an unchanged aggregate happen only while it is not HEALTHY, when `runAnalysisPass` returns at once. The exception is startup: a kind can become healthy just after the aggregate, which may cost one more coalesced pass. Phase 2A must confirm both with a test.
4. **Short names resolve in the pod's namespace.** Not true for host aliases, `hostNetwork` or a custom DNS policy. The planner must yield no plan for such a pod.
