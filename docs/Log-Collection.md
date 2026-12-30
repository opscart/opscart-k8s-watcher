# Log collection and attribution (DI-06D1)

Status: **approved and implemented**. Baseline `5ddb943`. Implements D1 of the DI-06D architecture freeze, as amended below. "Measured" means observed on 2026-12-25.

## Freeze revision 1.1

| | Revision 1.0 | Revision 1.1 (approved) |
|---|---|---|
| Log requests per investigation | 2 | **3, a retry included** |
| Tail reaches its 2 MiB cap | report that recent lines may be missing | one more request reads the newest 200 lines (256 KiB) |
| Run changes during collection | discard | discard; retry once if only one request was made and the same execution can still be read |

**Reason.** Measured below: a tail that reaches its byte cap has lost the newest lines, often the crash itself. There is no unconditional third read and no fourth.

**If the third read reaches its cap too**, the newest records were not all read. Coverage is partial (`newest_cut`, `newest_unverified`), the panel says "Recent records may be missing because the byte limit was reached", and no failure is linked to the run's exit. Recent coverage is never called complete in that case.

## Measured: a byte-capped tail loses the newest lines

The kubelet finds the start of the tail, then writes forward until `LimitBytes`. A disposable fake server and real pods (`opscart-di05a`, Kubernetes 1.35.1, cri-dockerd, one sample each) returned the same byte counts, rows and markers in every case below. Source: 6,000 lines, 3.0 MiB of it in the last 5,000.

| Request | Bytes | Rows returned | Start / middle / final marker |
|---|---|---|---|
| No tail, 128 KiB | 131,072 | 1–993, last record cut | yes / no / no |
| **5,000 lines, 2 MiB** | 2,097,152 | 1000–4318, last record cut | no / yes / **no** |
| 200 lines, 256 KiB | 126,400 | 5800–5999 | no / no / **yes** |

- The loss starts when the last 5,000 lines average more than about 419 bytes, timestamp included. For such logs **revision 1.0 missed a final crash that the previous 200-line read showed.**
- A log of exactly 128 KiB and a longer one both return 131,072 bytes. An exact-cap response never proves completeness, even when it ends in a newline.
- `TailLines` counts 16 KiB runtime fragments, not lines (live only: 2 "lines" returned 7,306 bytes; the fake returned 40,074). A tail can begin mid-record with a valid timestamp, and fewer than 5,000 returned lines does not prove the whole file was read.

## Collection

`investigateLocalLogs` → `readSelectedRun` (attempt, identity check, retry) → `collectRunLog` (requests) → `observeRead` (classification) → `DiagnoseLocal`. An AI log excerpt is taken from the same reads: `readEvidenceLog` → `collectRunLog` → `locateFailures`. It confirms the run afterwards and reads nothing again: when the run changed or cannot be confirmed, the evidence records that and holds no log text. The raw viewer and AI signal paths make their own reads and use none of this.

1. No execution: no log request. The panel says the container has not started and leads with the Kubernetes finding.
2. Start: no `TailLines`, 128 KiB. Below the cap and ending in a newline: complete.
3. Tail: 5,000 lines, 2 MiB. Completeness is proved by overlap with the start, never by line count.
4. Newest: 200 lines, 256 KiB, only when the tail reached its cap.
5. GET the pod again. UID, container ID, last-terminated ID and restart count must match, else everything the attempt read is discarded.

| | Log requests | Log bytes |
|---|---|---|
| Short log | 1 | ≤ 128 KiB |
| Long log | 2 | ≤ 2.125 MiB |
| Tail reached its cap | 3 | ≤ 2.375 MiB |
| Run changed after a single read, retried | 2, or 3 if the log outgrew one read | ≤ 2.25 MiB |

One 10 s deadline covers the investigation's requests; log reads stop 2 s before it so the identity check can still run. Classification follows the reads, is bounded by their bytes and checks the same deadline before every record and every report (`logsignal.ObserveContext`). It is checked once more when the answer is ready. If time has run out, the panel keeps the Kubernetes diagnosis and says the logs were not analyzed: a log diagnosis is never published after the deadline. When the client leaves, the analysis stops and frees its slot.

**Retry.** Once, only after an attempt that made a single request, and only while Kubernetes still offers the same container ID, as the current or the previous run.

**Overlap** (`joinSegments`). The end of one segment must equal the start of the next, record by record with timestamps, in exactly one alignment that spans two different timestamps. A shorter overlap could be an application repeating itself, so both segments stay and counts read "up to". The newest lines may also lie wholly inside a tail that reached its own limit; they are then recognized as part of it and not counted twice. An unjoined tail loses its first record, which may be a runtime fragment.

## Diagnosis across a gap

Each segment is classified on its own, so no exception or repeat count crosses a gap. A success after a gap still follows every failure before it, so it may show a recovery (see Selection and recovery).

- The newest segment with a failure that stands comes first. Failures before it stay in memory (`combinedDiagnosis.Earlier`), and the panel counts them as not related.
- An earlier failure competes with it only when no ordinary work was read after it and the run did not end long after it, or when the container's specification agrees with it. The usual signals then decide, or the result is ambiguous.
- When an earlier failure leads, the panel says it is not shown to have lasted or to have ended the run.
- `LogRead.EndUnseen` stops the engine from linking such a failure to the run's exit. It is the only change in `pkg/`.

## Evidence and what is presented

`logsignal` aggregates every failure report first and chooses what to present afterwards.

- **Pattern**: what a reader calls one failure (exception, operation, peer, port, condition, code). **Group**: a pattern about one named instance, with its own first and last report, count and workers. At most 512 of each per segment.
- When a segment has more, the least valuable group is dropped: never one of the newest 64, and after others when it stood, ended something, is of a rare kind, or a success concerns its peer or instance. Dropped reports are counted.
- Successes about a peer or instance are indexed apart, so dropping a failure does not lose them.
- At most 8 failures (`MaxFailures`) and 32 observations (`MaxObservations`) are presented. What is left out stays in `Reading.Evidence` and `Omissions`.

Two reports are the same failure only when their known parts agree. An error code alone never joins two, and an unknown part is `Unknown`, never a match. `Evidence` lives in memory with the diagnosis. It holds counts, lines, times and tokens that mean nothing outside one investigation, and no log text.

## Selection and recovery

`Examine` (each segment) → `Relate` (recovery) → `SelectFailure` (every kept failure of the read) → `Present` (at most 8). The selection runs before the presentation limit.

**Recovery** (`failure_recovery.go`). A success clears a failure only when both state the same run, dependency, port, operation and instance, and it follows the failure's last report. A success of another execution is set aside before anything else is compared. A part that is unknown never matches, not even another unknown one; a part that does not apply matches only itself.

Workers matter in one case. "Published order 7" clears order 7 whoever says it. A connection opened by another worker or thread shows that the endpoint accepts connections, so it clears a refused or timed-out attempt. It does not clear:

- a rejected, expired, invalid or missing credential
- a thread that the failure ended
- a worker that failed again after others had connected

The state is then `recovery_unknown`. A success that names no worker is not held to this, because asynchronous code often logs from another place. When only some instances of a failure recover, the panel shows one that did not.

| State | Requires |
|---|---|
| `recovered` | An explicit matching success later, also beyond a gap |
| `unresolved` | Complete identity, everything after the last report read, no success that could concern it |
| `recovery_unknown` | Anything else. It is no evidence of current impact: the panel never says the failure continues |

**Selection** (`failure_selection.go`). A failure can lead when it stood, was not handled, simulated or part of a shutdown, and nothing contradicts it. A later success affects this as follows:

| Later success | Container ready, no failing liveness probe | Otherwise |
|---|---|---|
| Names nothing ("Connection re-established") | Cannot lead | Can lead, as `recovery_unknown` |
| Names it in part (the host without the port, "broker reconnected") | Cannot lead | Cannot lead, unless it ended the application |

In a ready container a failure must also have been reported three times. When several can lead, these signals narrow them in order:

1. `terminal`: its record is fatal or unhandled, or says that the application did not start, and it says what or why. No ordinary work follows it
2. `last_output`: it is the last output of a run that failed, and no error record explains the failure
3. `specific`: it names an operation, condition or exception
4. `explained`: it says why it failed. A terminal record that says neither what nor why counts only after this
5. `standing`: no later success names it, even in part
6. `corroborated`: the container's specification agrees with it
7. `blocked_work`: its report shows the application's own work waiting
8. `persistent`: with a stated condition, it was still reported after the last report of every other, and no ordinary work was read between its reports

Two reports count as one failure when one wraps or repeats the other. They do not when they name different dependencies, ports, instances, operations or incompatible conditions, even with the same exception or error code. Refused, timed out and unavailable are compatible: one outage can show all three. An exception belongs to another report's chain when the chain has its type and its message; a type alone joins only a report that has no message. A report that says too little to be told from either of two does not join them, so the order of the records does not decide which failure is shown.

No product, dependency or exception is known by name, and the number of reports never decides by itself. The outcome is `selected`, `ambiguous` (two or more left), `insufficient` or `quiet`. It is separate from certainty, recovery, phase and Kubernetes impact.

**Phase.** It says when a failure was reported, never that it ended anything: a startup failure is `terminal` only when its record says so. `startup` needs a report that says so, or a log that shows the application starting together with Kubernetes evidence that the same run had not completed startup. Otherwise the phase is `running`, `shutdown` or unknown.

| Kubernetes evidence | Execution it applies to | Used for |
|---|---|---|
| `containerStatuses[].started`, with a startup probe | Running container whose `containerID` is the one read | Startup complete or not |
| `containerStatuses[].ready`, with a startup or readiness probe | Same | Startup complete |
| Event `Killing` from the kubelet for the startup probe | Ended run with the `containerID` read, event between its `startedAt` and `finishedAt` (5 s skew) | Startup not completed |
| Event `Unhealthy`, "Startup probe…", from the kubelet | Same, within one probe period and timeout of `finishedAt` | Startup not completed |
| `CodeRunningReady` without `CodeLivenessFailed` | The run read, by container ID. A liveness event names no run, so one last seen before this run started is not counted | Healthy: routine failures stay quiet |
| Container `env` and `envFrom` | The specification | `corroborated`: a variable reported missing has no source |

The status of the current run is never applied to an earlier one.

**Response.** `logs.selection`, `logs.failures` and `logs.omissions` hold codes, counts and evidence IDs only.

## Coverage

`logCoverage` holds counts, times and codes, never log text. "Complete available log" is not complete execution history: when the first record is 5 minutes or more after the run's start, the panel gives the interval and does not call it rotation.

**Record length.** Local analysis reads records of up to 64 KiB (`logsignal.MaxRecord`), measured without the kubelet timestamp and the line ending. A longer record is counted in `oversized_records` and skipped, and the panel says so; the other records are still analyzed, and a recovery after a skipped record stays unknown. Readiness and AI excerpts keep the 16 KiB limit (`logsignal.MaxLine`).

**Long reports.** One failure report keeps its first 400 lines, and up to 200 later lines around exception heads and cause markers. A report that loses lines stays marked partial.

## Cost

p50 / p95 of one analysis on an Apple M1 Pro, 100 samples after 5 warm-up runs. Synthetic runs read from memory; live runs use `opscart-di05a` and the production client.

| Path | Requests | Synthetic | Live |
|---|---|---|---|
| Small log | 1 | 10 / 12 ms | 54 / 194 ms |
| Start and tail, 2.1 MB | 2 | 726 / 866 ms | 1.15 / 2.60 s |
| Tail reached its cap, 2.4 MB | 3 | 804 / 965 ms | 1.25 / 2.08 s |
| 5,000 error records, 2.1 MB | 2 | 1.16 / 1.45 s | not measured |

These are the D1 figures. D2.3 runs a pattern only on text that holds a word the pattern requires. Two analyses at a time in a container with 0.5 CPU and 256 MiB, 870 ms of simulated API delay per read:

| Log | P1 p50 / p95 | D2.3 p50 / p95 |
|---|---|---|
| 5,000 error records (60 requests) | 9.39 / 10.01 s | 4.68 / 4.80 s |
| Tail reached its cap (12 requests) | 7.80 / 8.41 s | 3.61 / 3.72 s |
| Many hosts (12 requests) | 4.39 / 4.61 s | 3.12 / 3.30 s |
| 64 KiB records (12 requests) | skipped | 2.99 / 3.11 s |
| 64 KiB failure records, synthetic worst case (12 requests) | skipped | 7.90 / 8.31 s |

The same container against `opscart-di05a`, real log reads and no added delay:

| Log | P1 p50 / p95 | D2.3 p50 / p95 |
|---|---|---|
| 5,000 error records (60 requests) | 6.31 / 6.70 s | 2.50 / 2.69 s |
| Tail reached its cap (30 requests) | 4.28 / 4.81 s | 0.89 / 1.18 s |
| Many hosts (30 requests) | 2.30 / 2.48 s | 1.29 / 1.51 s |
| Small log (30 requests) | 67 / 91 ms | 18 / 54 ms |

Before D1, one 200-line read took 2 to 94 ms at p50 on the same synthetic logs. Nearly all the time D1 added was the classifier's pattern matching over the larger window; it allocates 35 to 60 MB per analysis. That is the cumulative total, not memory held at one time.

## Concurrency

At most **two analyses run at once in the process**, all clusters together. A preview of AI evidence that reads a log counts as one. Another request is refused at once with 429 and is not queued. Before this bound the limit was two per cluster, so the total grew with the number of clusters.

The table was measured for D1, before the D2.3 speedup. Bursts of N analyses in different clusters, three-request log (2.4 MB), log reads from memory. The container had the Helm chart's default limits (500m CPU, 256 MiB). War Room page requests and scans of 1,000 pods ran alongside.

| N | p50 / p95 before | Over 10 s | Peak RSS / heap | p50 / p95 with the bound | Over 10 s | Peak RSS / heap |
|---|---|---|---|---|---|---|
| 1 | 2.6 / 3.6 s | 0 of 12 | 94 / 53 MB | 2.5 / 2.8 s | 0 of 12 | 94 / 53 MB |
| 3 | 6.6 / 6.9 s | 0 of 12 | 119 / 70 MB | 6.3 / 7.3 s | 0 of 12 | 111 / 69 MB |
| 5 | 11.5 / 13.0 s | 15 of 15 | 135 / 90 MB | 5.4 / 6.8 s | 0 of 12 | 112 / 69 MB |
| 10 | 23.4 / 25.0 s | 20 of 20 | 193 / 145 MB | 5.0 / 5.3 s | 0 of 12 | 107 / 63 MB |

With the bound, latency is that of the analyses accepted. The process used 76 to 78 MB before any load, and the test's own log is part of that; a dashboard watching real clusters starts higher. CPU stayed at the 0.5 core limit in every case. At N = 10 the bound lowered page p95 from 303 to 26 ms and scan p95 from 2.4 to 0.7 s.

## Known limits

- Byte limits are enforced by the kubelet. The reader truncates a longer answer but does not stop it.
- Live rotation was not verified. A lab workload that logged continuously was analyzed, but no rotation was confirmed during those reads.

- A failure whose report or success names no port has an incomplete identity: its recovery is unknown.
- Several instances of one failure with the same condition, such as two partitions that time out, are one failure with a count.
- A terminal record that says neither what failed nor why, such as "FATAL Aborting", does not lead over a failure that does.
- Whether a connection pool as a whole works again is not concluded from one connection: a pool failure usually names no endpoint, so its recovery is unknown.
- A worker that reports its own end in a sentence, without the runtime's "Exception in thread", is not recognized as ended.
- One uncaught failure in a ready container is not surfaced as a finding; the response counts it.
- Past 512 kinds of failure in a segment, the least valuable are dropped before the selection. Their reports are counted.

## Open cases

| Case | Behavior today | Planned |
|---|---|---|
| Records above 64 KiB (`logsignal.MaxRecord`) | Counted, not interpreted; recovery after one is unknown | D2.5 |

The approved scenarios, including the 50,000-line case with its three recovery outcomes, are in `investigation_selection_test.go`.
