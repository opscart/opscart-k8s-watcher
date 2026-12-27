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

`investigateLocalLogs` → `readSelectedRun` (attempt, identity check, retry) → `collectRunLog` (requests) → `observeRead` (classification) → `DiagnoseLocal`. The raw viewer, AI excerpt and AI signal paths make their own reads and use none of this.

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

Each segment is classified on its own, so no exception, recovery or repeat count crosses a gap.

- The newest segment that reports a real failure leads. Failures before it stay in memory (`combinedDiagnosis.Earlier`) for D2, and the panel counts them as not related.
- An earlier failure leads only when nothing after it reports one. The panel then says it is not shown to have lasted or to have ended the run.
- `LogRead.EndUnseen` stops the engine from linking such a failure to the run's exit. It is the only change in `pkg/`.

## Evidence and what is presented

`logsignal` aggregates every failure report first and chooses what to present afterwards.

- **Pattern**: what a reader calls one failure (exception, operation, peer, port, condition, code). **Group**: a pattern about one named instance, with its own first and last report, count and workers. At most 512 of each per segment.
- When a segment has more, the least valuable group is dropped: never one of the newest 64, and after others when it stood, ended something, is of a rare kind, or a success concerns its peer or instance. Dropped reports are counted.
- Successes about a peer or instance are indexed apart, so dropping a failure does not lose them. Whether one is a recovery is not decided here.
- At most 8 failures (`MaxFailures`) and 32 observations (`MaxObservations`) are presented. What is left out stays in `Reading.Evidence` and `Omissions`.

Two reports are the same failure only when their known parts agree. An error code alone never joins two, and an unknown part is `Unknown`, never a match. `Evidence` lives in memory with the diagnosis. It holds counts, lines, times and tokens that mean nothing outside one investigation, and no log text.

## Coverage

`logCoverage` holds counts, times and codes, never log text. "Complete available log" is not complete execution history: when the first record is 5 minutes or more after the run's start, the panel gives the interval and does not call it rotation.

## Cost

p50 / p95 of one analysis on an Apple M1 Pro, 100 samples after 5 warm-up runs. Synthetic runs read from memory; live runs use `opscart-di05a` and the production client.

| Path | Requests | Synthetic | Live |
|---|---|---|---|
| Small log | 1 | 10 / 12 ms | 54 / 194 ms |
| Start and tail, 2.1 MB | 2 | 726 / 866 ms | 1.15 / 2.60 s |
| Tail reached its cap, 2.4 MB | 3 | 804 / 965 ms | 1.25 / 2.08 s |
| 5,000 error records, 2.1 MB | 2 | 1.16 / 1.45 s | not measured |

Before D1, one 200-line read took 2 to 94 ms at p50 on the same synthetic logs. Nearly all the added time is the classifier's pattern matching over the larger window; it allocates 35 to 60 MB per analysis. That is the cumulative total, not memory held at one time.

## Concurrency

At most **two analyses run at once in the process**, all clusters together. Another request is refused at once with 429 and is not queued. Before this bound the limit was two per cluster, so the total grew with the number of clusters.

Bursts of N analyses in different clusters, three-request log (2.4 MB), log reads from memory. The container had the Helm chart's default limits (500m CPU, 256 MiB). War Room page requests and scans of 1,000 pods ran alongside.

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

## Regression cases for D2

Not finished. The harness is the DI-06A replay corpus.

| Case | Behavior today | Expected of D2 |
|---|---|---|
| N04, simulated failure in a healthy workload | Leads the diagnosis, labeled as simulated (false alarm; quiet before D1) | Quiet, or ranked below any real evidence |
| L02, 5,000-line pool exhaustion | Wrong focus: leads with a JDBC startup failure, not the exhausted pool | The pool exhaustion leads |
| Startup attribution | Once a log shows the application starting, every failure counts as a startup failure until a "Started" line is read, however late (L02, L06, L11, L12) | Startup wording needs positive evidence, not absence alone |
| Eight failures per segment (`logsignal.MaxFailures`) | Chosen by weight, kind and position from up to 512 kept groups; losses are counted (`Omissions`) | The selection uses the kept evidence |
| 32 observations per segment, 64 with Kubernetes evidence | A failure, a probe request and the latest of each kind of request outlast repeated requests | Omissions reach the panel |
| Records above 16 KiB (`logsignal.MaxLine`) | Counted, not interpreted | A failure in such a record is found or its loss is stated |
| Recovery beyond an unobserved gap | An earlier failure may lead, "not shown to have lasted" | Explicit state: recovery unknown |
| Pattern-matching cost | Nearly all analysis time (Cost, Concurrency) | Not worse; measured before any optimization |

**Required 50,000-line case** (freeze, D2). Failure at line 500, recovery at line 15,000 in the unread gap: expect *recovery unknown*. Then with a visible recovery: *recovered*. Then with a later tail failure and no recovery: *unresolved*. `TestDiagnosticReplayUnseenRecovery` covers the first form and D1's wording only; the states and the other two forms are D2.
