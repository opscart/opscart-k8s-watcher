# OpsCart | Roadmap and Claude handoff

**Planning checkpoint · 17 December 2026**
Last confirmed local and remote commit `0eb7cba` on `feat/dashboard-ui-modernization`. Verify HEAD at every handoff. This is a planning record, not a live Git status.

## 📌 Keep visible

1. **Finish INV-3C1.** Opus is reviewing the uncommitted episode lookup. Record its findings and commit the reviewed changes separately before starting UI work.
2. **Finish the two pages next.** INV-4A Evidence first, then INV-4B AI Analysis. Use the existing backend. Review and commit each independently. Keep new backend features out of both UI changes.
3. **Keep application diagnosis a product priority.** Preserve the relevant application context, correlate it with Kubernetes state, identify what is missing, then request only the additional evidence needed. Make useful local diagnosis possible with AI disabled.
4. **Keep collection, transmission and execution separate.** Each needs its own policy. No implicit AI requests, write operations or terminal access. Preserve customer choice of provider and data location.
5. **Bound the cost.** No automatic LLM requests or continuous background log ingestion. Use targeted retrieval, per-request limits and visible coverage gaps.

## Working agreement

- Work in `~/Source/opscart-k8s-watcher` on the single dashboard feature branch. One agent edits at a time. Keep the detached RAG worktree and untracked `.claude/` untouched.
- Check branch, HEAD and status first. Read AGENTS.md. Preserve unrelated changes. No new worktrees, commits, staging, pushes or PRs by the agent unless explicitly requested. The owner reviews and commits. Merge to main after the dashboard release review.
- Opus owns implementation and validation. Reserve Codex for bounded independent checks, especially data disclosure, authorization, cross-cluster binding and log viewer behavior.
- Design reference is `OpsCart-Investigation.html`. Attach it to a fresh session. The prototype uses synthetic data. The planned-features toggle, scenario selector and mock content are design aids only. Browser rendering was not verified when the prototype was created.
- Original audit is `~/Source/opscart-enterprise-audit/audit-output/13-FINDINGS-REGISTER.md`. Keep that report as historical evidence. Track later work in the register below.

## Confirmed baseline

| Area | Delivered | Boundary |
|---|---|---|
| Dashboard | Shared shell, Overview, War Room, Namespaces, Nodes, grouped Incidents, Resource Efficiency and reports | Phases 5 and 8 integrated at dfc7f15. Verify remaining screens before final release. |
| Incidents | All clusters, grouping by resource, node and namespace scopes, genuine recurrence, retained history, CSV and Evidence timeline links | No user-facing incident numbers or new retention scheme. Preserve #incident-timeline. |
| Privacy | F-01, F-03, F-13, F-14, F-15 integrated through ef99fe5 | Sharing defaults off. Local log viewing is separate. Excerpt redaction has limits. |
| INV-1 and INV-2 | Local planner and bounded scan projection | Initial readiness 503 and application token 401 strategy only. Correlation cannot prove cause. |
| INV-3A and INV-3B | Bounded executor, verified current-run reader and local classifier through 1e745b6 | Synthetic client-go tests. No production route or automatic execution. No trusted production authorizer at this checkpoint. |
| Integration | 0eb7cba combines both branches. User reported full tests, race checks, vet, build and push passed. | Existing AI workflow and new local executor remain separate. |

## Current gate · INV-3C1

Opus reports an optional SQLite episode reader and production dependency wiring. Follow-up review is in progress. No final commit confirmed.

- [ ] Establish when the raw configured key actually identifies a cluster. The empty key can be reused after a kubeconfig switch. Reject ambiguous execution while preserving ordinary dashboard viewing.
- [ ] Test the retention proof across dashboard and CLI writers, snapshot ordering, pruning and failed persistence. Check whether retained DETECTED suffices. Verify legacy aliases, equal timestamps, genuine reopens, absorbed flaps and event ordering.
- [ ] Document unavailable history separately from an actual episode change where feasible. Measure indexed lookup latency and allocations. Confirm production authorization remains absent.
- [ ] Record older active incidents or CLI-written incidents that cannot be verified. Plan a stable physical cluster binding and durable episode generation independent of pruned event counts. No schema change in this task.
- [ ] Review final ZIP and validation, commit separately and record HEAD here.

## Fresh-session prompt · INV-4A Evidence

> Work only on INV-4A in the repository and branch above. Confirm INV-3C1 has been reviewed and committed. Read the working agreement, inspect the attached prototype and inventory existing workload, namespace and node paths before editing. Use the production shared shell and preserve existing URLs, selectors, back links, AI tab and conditional behavior. Implement the following checklist. Stop after the Evidence review package. Do not change provider behavior, connect the executor, add streaming or introduce new Kubernetes requests on page load.

- [ ] Resource-first heading, severity, classification, scope, focus pod, freshness, validated return navigation and tabs. Evidence stays the default.
- [ ] Two responsive panels for failure summary and current observation. Separate pod phase, readiness, waiting reason, last termination, exit code, restarts, age and timestamps. Use existing recommendations. Mark unknowns honestly.
- [ ] Full-width on-demand log viewer. Preserve existing current/previous semantics and 200-line, 256 KiB limits. Search loaded lines, show actual counts and matches, next/previous, wrap, expand, restore, copy with fallback, refresh and timestamps when available.
- [ ] Clear stale content on source change. Prevent delayed responses replacing newer selections. Safely render hostile text. No log persistence, console output or automatic AI calls. Handle denied, disabled, empty and unavailable states.
- [ ] Events and resource/probe panels. Preserve placement, blast radius, related resources, copyable commands, recommendations and timeline. Direct timeline links must expand and scroll, including retained history for deleted pods.
- [ ] Leave a clean insertion point above logs for future local findings. Hide unsupported features. Preserve node and namespace investigations.

## Fresh-session prompt · INV-4B AI Analysis

> Start after INV-4A acceptance. Work only on AI Analysis and use the same shell and identity header. Inspect the existing real provider, preview, refinement and cache contracts. Implement the checklist below using supported fields. Preserve the Evidence page. Record backend gaps separately. Do not implement new collectors, providers, authorization, automated remediation or knowledge retrieval. Stop after the AI Analysis review package.

- [ ] Cover disabled, unconfigured, not generated, generating, completed, stale and failure states. Keep Evidence available when AI is off.
- [ ] Before submission show destination, model, sharing policy, resource identity, captured time, included evidence and available omissions. Keep the full outbound body accessible in an expandable view. Avoid duplicate evidence dumps.
- [ ] Separate the next request preview from evidence used in a previous result. Show finding, citations, recommended check or justified remediation, recovery verification and missing evidence. Preserve existing refinement, cancellation and regeneration flows.
- [ ] Respect off, signals and excerpts policies, log access and incident evidence settings. Test stale previews, permission tightening, pod replacement and episode changes. Do not imply enforced approval until F-04 is complete.
- [ ] Keep future knowledge sources, cost estimates, execution buttons and unsupported certainty scores hidden. Review the final visual layout separately from Evidence.

## Acceptance for both UI tasks

- [ ] Use synthetic fixtures only. Include Spring startup failure, OOMKilled followed by waiting, probe 503, image pull failure without logs, multiple containers, init failure, deleted pod, node, namespace, stale cluster, no persistence, denied logs and AI disabled.
- [ ] Exercise browser interactions at 1440, 1280, 1024, 768 and 390 px. Check keyboard use, focus, safe rendering, long names, no page overflow, no unexpected reads or provider calls. Verify browser tests actually ran.
- [ ] Run focused tests repeatedly, full Go tests, dashboard race tests, vet, build, changed-file gofmt, JavaScript syntax and whitespace checks including untracked files. Report skipped or intermittent tests.
- [ ] Deliver a complete patch against starting HEAD using a temporary index, status, file list, diff stats, before/after screenshots, validation and remaining risks. Keep credentials, databases and binaries out. Review each task separately.
- [ ] Close the UI milestone after both pages pass acceptance. Validate together against local Minikube with synthetic workloads. Confirm navigation from War Room, Incidents and Nodes. Live streaming and future intelligence remain independent milestones.

## After the pages · sequenced backlog

| Order | Work | Completion condition |
|---|---|---|
| 1 | Bounded recent and live logs | Configurable recent window, current-run follow, pause/resume, jump to newest, disconnect and cancellation, restart handling, bounded memory, concurrency and proxy tests. Previous run remains a snapshot. No AI streaming. |
| 2 | INV-3C2 local authorization | Trusted server-side identity and permission bound to action, cluster, episode, pod UID, container and run. Default deny, expiry, revocation and replay tests. A browser flag cannot authorize a read. |
| 3 | INV-3D investigation API | Explicit operator request, revalidation, cancellation, budget accounting and allowlisted results. No provider dependency. Show observations, reported facts, gaps, correlation and next check in Evidence. |
| 4 | INV-4C application evidence | Preserve useful startup context and exception chains. Add bounded support for Java, .NET, Python, Node.js, Go, databases, messaging and identity errors. Keep unknown formats diagnosable. |
| 5 | Evidence packaging and AI evaluation | Select relevant facts, deduplicate, preserve provenance and omissions, sanitize, estimate cost, enforce policy, preview and approve. Compare evidence quality and diagnosis quality separately using the audit’s 25 scenarios. |
| 6 | More strategies | CrashLoopBackOff, OOMKilled, ImagePullBackOff, scheduling, volumes, init containers and dependency failures. Handle previous runs explicitly. Test causal claims against trusted configuration. |

**Regression to retain.** A Spring startup line reports profile prd, followed by BeanCreationException and a missing payments.base-url property. The current excerpt test preserved the exception but dropped the profile banner. Preserve relevant context from the same run. Do not recommend changing prd to prod unless an approved specification establishes prod. A ClassNotFoundException alone cannot identify the missing dependency version.

**Proposed cost targets, pending measurement.** Start with one on-demand model call, about 4,000 total input tokens including instructions, 1,000 output tokens, 500–1,500 log tokens, 300–700 Kubernetes tokens and up to three relevant knowledge excerpts within the total. Measure latency, memory, token use, cost and diagnostic accuracy. Local viewing limits and outbound budgets are independent. The current readiness executor has separate limits of three steps, eight accounted requests, 256 KiB of log content and ten seconds. Verify lower-level resend accounting, clock skew and newest-line coverage.

## Enterprise audit register · 34 original findings

Five have targeted implementation commits. Remaining entries are follow-up or verification work from the original audit. Recheck the current code before classifying any as still defective.

| ID | Priority | Disposition or next action |
|---|---|---|
| F-01 | P0 | 0539606 redaction fixes. Keep synthetic leakage tests and extend formats. |
| F-02 | P1 | Strict privacy mode for personal data, hosts and IPs. |
| F-03 | P1 | 8756cc1 outbound disclosure. Retest preview and transmitted request equality after UI edits. |
| F-04 | P1 | Enforced transmission approval tied to exact request, destination and policy. Separate from local log approval. |
| F-05 | P1 | Customer control over resource names and other identifiers, including pseudonyms. |
| F-06 | P1 | Preserve common diagnostic formats, structured lines, warnings and startup context. |
| F-07 | P1 | Verify kubelet tail and byte limits on a test cluster. Surface partial or uncertain coverage. |
| F-08 | P1 | Report omitted failure blocks, ambiguity and repeats across AI paths. Local reader has partial coverage reporting. |
| F-09 | P1 | Treat logs as untrusted. Validate proposed changes against trusted specifications. |
| F-10 | P1 | Per-user authentication, permissions and privacy-preserving disclosure audit. |
| F-11 | P1 | Least-privilege pod log access by cluster and namespace. |
| F-12 | P1 | Provider capability model and compatibility testing beyond the Responses API. |
| F-13 | P1 | f33e28e HTTPS and explicit loopback development exception. Keep redirect tests. |
| F-14 | P1 | ef99fe5 default-deny log transmission. Preserve off, signals and excerpts migration guidance. |
| F-15 | P2 | 0a73bca episode-bound preview. Distinguish from new executor binding. |
| F-16 | P2 | Cache identity must include actual evidence and policy version. Verify invalidation and replay. |
| F-17 | P2 | Replace redundant live blast-radius lists with informer evidence where possible. Propagate cancellation. |
| F-18 | P2 | Server timeouts and browser security headers, tested with future streaming. |
| F-19 | P2 | Remove external font dependency for restricted networks. |
| F-20 | P2 | Review Azure pricing egress, explicit controls and offline defaults. |
| F-21 | P2 | Preserve diagnostics lost through over-redaction without relaxing secret protection. |
| F-22 | P2 | Recheck provider and log disclosure wording in Helm examples after privacy changes. |
| F-23 | P2 | Safe image pull diagnostics from image identity and relevant events. |
| F-24 | P2 | Handle oversized structured log records with bounded parsing and omission reporting. |
| F-25 | P2 | Inspect eligible init-container failures in refinement. |
| F-26 | P2 | Update obsolete prototype comments. |
| F-27 | P2 | Check regression coverage for replaced pods, restart triggers and ambiguous containers. |
| F-28 | P2 | Consider extracting pure log processing from the dashboard package. |
| F-29 | P3 | Format warroom_ai_snapshot_evidence.go separately. Track unrelated azure_pricing.go formatting. |
| F-30 | P3 | Reconcile health endpoint authentication documentation and behavior. |
| F-31 | P3 | Repair event-driven cluster state documentation link. |
| F-32 | P3 | Restrict diagnostics disclosure of another user’s last investigated pod. |
| F-33 | P3 | Evaluate bounded provider retries with Retry-After, cancellation and duplicate billing safeguards. |
| F-34 | P3 | Identify provider traffic using a product User-Agent without customer identifiers. |

## 📌 Future product direction

- **Knowledge.** Ship generic, versioned framework guidance with OpsCart. Add opt-in customer files, runbooks, architecture, deployment manifests, approved POM and YAML sections, shared library versions and prior resolutions. Support local folders, storage and repositories through scoped read-only connectors. Enforce source permissions, freshness, revision and citations. Keep indexing incremental and semantic retrieval optional.
- **Deployment choice.** Support AI disabled, fully offline, on-premises inference, customer gateways, Azure Foundry and approved external providers. Verify provider capabilities, identity, endpoints, regional restrictions and egress independently. Avoid requiring cloud storage, a GPU or a vector database.
- **Operational memory.** Aggregate recurring timeline episodes, preserve drill-down, support durable identity across retention, and assess evidence storage separately from raw log retention.
- **Terminal access.** Separate future opt-in pods/exec capability with distinct authorization, session controls and auditing. A shell can change container state. Never enable it implicitly through read access.
- **Remediation.** Diagnose → investigate → propose → human approval → execute → verify → rollback if needed. Start with reviewed changes and dry runs. Consider autonomous fixes only for narrowly approved reversible actions with audit and stop controls.
- **Release follow-up.** Review shared stale badges, narrow layouts, workbook compatibility, intermittent acquisition and evidence tests, and remaining dashboard screens including Security, Node Optimization, Settings and Diagnostics. Confirm their scope before declaring a release.

## Update after each accepted task

Record the date, task, commit, validation, remaining risks and next owner. Keep implementation status separate from design approval. Transfer unresolved findings forward even when the UI milestone closes.
