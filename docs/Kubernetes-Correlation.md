# Kubernetes correlation and probe diagnosis (DI-06C)

Status: **approved with conditions and implemented**, awaiting review. Baseline: `44ebb52`, measured live on 2026-12-25.

## Baseline findings that change the plan

| Item | Result |
|---|---|
| s7, previous run | **The known bug does not reproduce.** Pool exhaustion (the uncaught `RuntimeError`) already leads; statsd is only mentioned. D5 rests on harness cases 17, L02 and L10. |
| s9, current run | False alarm reproduced ("something it requires could not be found", 10 reports). |
| Persistence | 0 matches in `opscart.db`. It has four tables, and none stores finding text. Not a blocker for DI-06B. |
| `checkout-api` | **It has no Killing event.** Only Unhealthy remains (1,520 times, last seen 42 min before the latest run). D1's rule "Killing seen more than once" cannot diagnose it. |
| s1 | Last Killing is 36 min older than the latest run. It expires about 1 h after its last update (default event lifetime), and s1 then looks like `checkout-api`. |
| D3 | War Room rows drop on the first Ready scan. s7 also switched type to `high_restart_count`. Across all clusters, the database holds about 260 `crash_loop` and 2,190 `high_restart_count` REOPENED events. |

## D1: restart attributed from a pattern

Inputs already in the Case: `probe_configured`, `liveness_probe_failed` / `startup_probe_failed` (`Status`, `Detail.Count`), `container_terminated` and the restart count. **New:** `Detail.Count` on `probe_restart_triggered`, which the adapter drops today.

If no Killing event falls inside the run, attribute the restart as **probable** when all of these hold:

- At least 2 restarts, and the latest run ended with 0, 137 or 143 and was not OOMKilled.
- The run lasted at least `initialDelay + (failureThreshold - 1) x period`, less 1 s for whole-second timestamps. A shorter run cannot have failed the probe often enough, so its cause stays "not established". An unknown threshold or period counts as too short.
- A failure of that probe kind is still recorded for this pod UID. When no event remains, the probe's own rejected request in the log (D2) counts as that failure.
- Either (A) Killing was counted at least twice, or (B) no Killing is retained, `failureThreshold` is 1 and at least 2 failures were counted. With threshold 1, every liveness or startup failure makes the kubelet stop the container.

With a higher threshold and no Killing event, the cause stays "not established". I use no "recent" window: both live cases exceed 30 minutes, and event expiry already bounds age. A pod's probes cannot change, so the pod UID proves the configuration is the same.

Result: `probe_restart_attributed` with a new gap, `restart_event_not_in_run`. It leads the Kubernetes findings. A real application failure in the log still outranks it.

## D2: the probe's own request

`logsignal.Read` gains the container's HTTP probes, the pod IP and any configured Host header, all from the pod spec and status. A matching record becomes a new observation, **`probe_request_logged`** (`Detail.Path`, `Detail.Probe.Kind`, `Status`, `Detail.Count`), instead of `application_failure_reported`. Only the *configured* path is kept; other request paths never leave `logsignal`.

A record matches when its request path equals the probe path **and** it reports nothing beyond that path being rejected. "GET /ready 503: database refused connection" stays an application failure. A record that shows a method other than GET, or a user agent other than `kube-probe/`, is another client's and never matches; the agent is not compared when the probe's `httpHeaders` set a `User-Agent`. A record that shows neither, such as an nginx error line, is matched by its path. For the path `/`, the record must also identify the kubelet (`kube-probe` agent, or Host equal to the pod IP). Ports are compared only when the record states one.

`server: [REDACTED]` comes from the release vocabulary, not credential masking. `localhost` stays redacted in this milestone: a known limitation.

## D3: recently restarting

Decided from pod status in `pkg/analyzer`, with **no stored state**. A running container is still crash looping when it has at least 2 restarts, its last run ended less than 10 minutes ago, and that run lasted less than 10 minutes. The kubelet resets its backoff after 10 minutes of running, so the window matches Kubernetes. The 60 s clock pass expires it.

I would not use operational memory: it keeps one count per workload with no time of increase. The existing "probe event and not ready" check gets the same extension, so s1 keeps its type. The CLI scanner (`pkg/scanner/cluster.go`) has the same gap and gets a separate ticket.

## D4: missing environment variable

After the log read, the adapter checks the reported key against the container's `env` and `envFrom`, and adds **`environment_key_checked`** (`Detail.Key`; `Detail.Reason` = `not_set`, `set` or `possible_source`; `Detail.Resource`). It never reads values.

`KeyError: 'ORDER_ID'` from a request body looks identical to s2 today, so a name alone would produce false confirmations. **Confirmed** therefore needs the report itself to show an environment lookup by the runtime's own `os` frame. A message that calls the name an environment variable can only make it **probable**, as does an `envFrom` source or an optional reference. A bare `KeyError` with neither sign gets no environment claim at all: it is as likely a key of a request body. "In environment prod" names a deployment stage and is no sign. Names Kubernetes injects for Services (`*_SERVICE_HOST`, `*_PORT`) are never confirmed.

## D5 and D6

- **D5:** `Continued` also accepts request records with a 2xx/3xx status, excluding probe paths and the metrics path (`prometheus.io/path`, default `/metrics`). The verb list stays, for applications that serve no HTTP.
- **D6:** in a Ready container, an error record stating the 4xx response it returned is `handled`. "Handled exception" needs one word-order addition to the existing handled pattern.

## Strength in the panel

`Strength` cannot carry this: it is capped by the weakest cited evidence, so s2 would always read "reported". Add `Finding.Certainty`, set by the rule and checked by `Validate`:

| Certainty | Panel | Requires |
|---|---|---|
| `confirmed` | "Confirmed", also as the badge, without the generic "not established" notes. An unhandled failure is a "Supported link" to the same run's non-zero exit | The spec or status states the fact; no unverified-cause gap |
| `probable` | "Probable: …" plus one sentence saying why | At least one gap naming what is missing |
| empty | As today | |

## Serialization

A round trip lost `Continued`, `Repeated`, `Unmarked`, `Unlabelled`, `Inner` and `LastAt`, which affect ranking or wording but hold no message text. They are now serialized. `Reported` and `Statement` hold log text and stay excluded on purpose, grouped in `FailureText`; `Detail.Message` stays excluded too. The test requires equal findings, order, certainty and decision, and allows only that text to differ.

## Tests whose expectations change

| Test | Change |
|---|---|
| `TestDiagnoseProbeLivenessEndpoint` / earlier event | Has one earlier Killing and threshold 1. It must state a count; repeated becomes probable. |
| same / unattributed; earlier access denial | Threshold 1, 40 failures: now case B, probable. |
| `checkout-api` in the Kubernetes and combined fixtures, and "checkout endpoint and timing" | They assert that an earlier probe event never explains the restart. This is the live defect. |

New negative cases keep the old caution: threshold 3 without Killing, exit 1, OOMKilled, one restart, and a run too short to reach the failure threshold.

## Decisions taken in review

1. **D1 case B:** accepted, with the logged probe request as supporting evidence when no events remain.
2. **D4 confirmation:** the runtime's `os` frame may confirm; the word "environment" may not.
3. **D6 word order:** accepted as the one vocabulary exception. It may lower a failure's rank, never create one.
4. **Certainty:** `Validate` rejects `probable` without a gap and `confirmed` with an unverified-cause gap.

## Known limits

- `localhost` is redacted in panel text.
- Harness case 17 still leads with the metrics error: its four lines hold no request between the two failures.
- A liveness probe with a threshold above 1 whose Killing event has expired stays "not established".
