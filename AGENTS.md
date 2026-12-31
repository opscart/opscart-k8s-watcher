# OpsCart Agent Engineering Guide

Repository-wide rules for coding agents working on OpsCart. Read this file before
modifying code, then the subsystem files that apply to your change.

## Product and boundaries

OpsCart is a read-only Kubernetes operations and diagnostics tool: a web
dashboard and a CLI that observe clusters, diagnose failures locally, and can ask
an AI provider for a second opinion when an operator requests it.

- Do not introduce mutating Kubernetes operations unless the task explicitly
  requires a write-capable feature. Writes through the fake client in tests are
  fine.
- The shipped RBAC grants `get`/`list`/`watch`, plus `get` on `pods/log`.
- Diagnosis works with AI disabled.

## Subsystem instructions

Before editing files under a path below, read the listed file. Your tool may not
load it on its own. For a change that spans packages, read every file that
applies; do not read the others.

| Editing | Read |
|---|---|
| `cmd/opscart-dashboard/` | [cmd/opscart-dashboard/AGENTS.md](cmd/opscart-dashboard/AGENTS.md) |
| AI, disclosure, preview or redaction code in `cmd/opscart-dashboard/` (`ai_*`, `*_ai*`, `evidence_*`, `log_redact.go`, `failure_context.go`) | also [pkg/aianalysis/AGENTS.md](pkg/aianalysis/AGENTS.md) |
| Diagnosis code in `cmd/opscart-dashboard/` (`investigation*`, `diagnostic_*`, `ai_log_signal*`, `log_redact.go`, `failure_context.go`) | also [pkg/logsignal/AGENTS.md](pkg/logsignal/AGENTS.md) |
| `pkg/aianalysis/` | [pkg/aianalysis/AGENTS.md](pkg/aianalysis/AGENTS.md) |
| `pkg/acquisition/` | [pkg/acquisition/AGENTS.md](pkg/acquisition/AGENTS.md) |
| `pkg/clusterstate/` | [pkg/clusterstate/AGENTS.md](pkg/clusterstate/AGENTS.md) |
| `pkg/compare/` | [pkg/compare/AGENTS.md](pkg/compare/AGENTS.md) |
| `pkg/logsignal/`, `pkg/investigation/`, `pkg/diageval/` | [pkg/logsignal/AGENTS.md](pkg/logsignal/AGENTS.md) |
| `pkg/store/` | [pkg/store/AGENTS.md](pkg/store/AGENTS.md) |
| `helm/`, `deploy/` | [helm/AGENTS.md](helm/AGENTS.md) |

Keep a rule in one place: repository-wide rules here, subsystem rules in the
subsystem file. A subsystem file adds to this one and does not relax it. Do not
record branch names, milestone status or other temporary state in these files.

## Engineering principles

- Preserve correctness first.
- Prefer simple, explicit, maintainable code over clever abstractions.
- Inspect the repository instead of guessing. Prefer evidence and measurements
  over assumptions.
- Treat unknown, degraded, unsupported or incomplete state explicitly.
- Preserve determinism where ordering or state transitions are observable.
- Do not silently change product semantics while changing architecture.
- Do not add speculative infrastructure, resources or abstractions without a
  current consumer.

A good change is correct, scoped, readable, testable, reviewable and explainable.
Passing tests is not enough: leave the codebase easier to reason about.

## Scope and architecture

- Stay within the active task and phase. No unrelated cleanup, renames or package
  moves, speculative features, mixed architecture phases or silent expansion.
- Report unrelated problems separately; fix them only if they block the task.
- For architecture work, read the design document the task names or that covers
  the area, and confirm the change belongs to the current phase. Check its status
  line before treating it as implemented.
- A design marked **FROZEN** is authoritative for its phase. Change it only for a
  correctness blocker, a disproved repository or dependency assumption, or
  measurements showing it cannot meet its objective. Then stop and report the
  failed assumption, evidence, smallest change, correctness impact and timeline
  impact. A preferable design idea is not enough.
- Where the active architecture document is stricter than this file, follow it.
- Roadmap and handoff documents are dated records. Take branch, HEAD and
  working-tree state from Git.
- Code comments citing `docs/08 §N` mean the event-driven cluster-state design,
  which is no longer in the tree, not the current `docs/08-*` file.

## Workflow

Before a non-trivial change, inspect the relevant packages, their ownership and
data flow, existing tests and patterns, file sizes, architecture constraints, and
any persistence, concurrency and Kubernetes API-call implications. Give a short design first when
the task asks for one.

Do not ask what the repository can answer. Ask only when a decision needs the
user's intent or business context that code and documents cannot supply. State
uncertainty, inspect further and offer the fewest meaningful options; do not
guess around missing evidence.

## Code quality

### Naming and functions

- Use concise domain names (`BuildSnapshot`, `WaitForSync`, `MarkAbsent`), not
  sentences, and prefer terms the repository already uses. Do not repeat package
  or type context. Avoid vague names such as `DoWork`, `ProcessData` or
  `Manager`, and unconventional abbreviations. Exported names are contract.
- Give each function one responsibility. Review it for decomposition when it
  mixes domains or acquisition, persistence and publication, nests deeply, needs
  long explanation, or is hard to name or test. Avoid 100+ line functions where
  natural boundaries exist.
- Prefer small, cohesive functions, but do not create helpers for trivial
  expressions, hide straightforward logic behind indirection or split code to
  meet a number.

### Files and packages

- One coherent responsibility per file, named for its behavior, following the
  package's conventions. Avoid `helpers.go`, `utils.go`, `common.go`, `misc.go`,
  `manager.go` and packages of those kinds. Check for name collisions.
- Line counts are review signals, not mechanical limits:

| | Target | Review cohesion | Normally split before completion |
|---|---|---|---|
| Production Go | <= 500 | 500–650 | > 650 |
| Test Go | <= 700 | 700–850 | > 850 |

- Do not create or materially expand production files of 1,500 lines or more, or
  keep growing 2,000-line test files that have separable behaviors. A cohesive
  file with no meaningful boundary is a documented exception; do not fragment it
  to meet a number.
- In an already-large file, do not make things materially worse, put a distinct
  new responsibility in a focused file, and do not refactor it unasked.
- Put code in the package that owns the responsibility. A new package needs a
  real domain or architectural boundary.

### Comments, abstractions and dependencies

- Comments explain why, invariants, constraints, ownership and edge cases, not
  what the code says. Update stale comments with the behavior they describe.
- Keep design documents concise; do not duplicate one.
- Prefer explicit code to generic frameworks (informer registration, reflection
  plumbing, event buses, generic collections, repositories or service managers)
  for a fixed, known set, unless an existing pattern clearly reduces complexity.
- Add no dependency without a clear need that the standard library and current
  modules cannot meet. Weigh its maintenance cost and explain it.

### Tests

- Organize tests by behavior and test invariants, not incidental implementation.
  Put regression cases in the existing file for that behavior, with descriptive
  subtest names. Split a file that covers distinct behaviors, but do not create
  tiny files. Keep history such as "phase 2" out of file names.
- Keep tests deterministic. Avoid long sleeps; use a narrow time seam or persisted
  timestamps, not a broad clock framework.
- Give concurrent code race coverage that asserts invariants, not scheduling.
- A skipped test is not a passing test. Browser tests skip unless
  `OPSCART_BROWSER_TESTS=1`. `OPSCART_RUN_LIVE_*` tests call a real AI provider:
  run them only when the user asks.

## Evidence and errors

Never silently convert unknown to zero, healthy, absent or resolved, and do not
fabricate values to keep a pipeline moving. Mark degraded, unavailable, partial or
unsupported state. Do not suppress errors without a documented reason. A fallback
must be explicit, leave evidence that it happened, and not pose as exact.

## Kubernetes safety

- One acquisition owner per cluster. Do not add analyzer-specific watchers or
  duplicate LIST paths where shared acquisition exists. Analyzers consume
  snapshots. The CLI and some analyzers still take a client; do not copy that into
  new dashboard analysis or migrate it as a side effect.
- Let client-go own LIST/WATCH: do not reimplement reconnect, resourceVersion
  recovery, `410 Gone` handling or relist loops unless a documented requirement
  proves client-go insufficient. (Older documents cite this as `AGENTS.md` 10.2.)
- Informer and snapshot objects are read-only. Never mutate them.
- Do not invent a global resourceVersion or fabricate one.
- A call that returns no error does not prove health. Do not advance lifecycle
  decisions on degraded, stale or resyncing evidence.
- Coalesce events; do not run one analysis per Kubernetes event. Do not add
  dependency routing, change journals or analyzer DAGs before measurements
  justify them.

## Concurrency, clusters, time and data

- Give concurrent code explicit ownership and synchronization. Avoid shared
  mutable global state, locks held across slow external calls and nested locking;
  document non-obvious assumptions.
- Cluster runtime state (acquisition, state, generation, health, coordinator,
  publication) is per cluster. Failure, resync, stop or load in one must not
  corrupt another. No shared mutable cross-cluster state unless explicitly
  designed.
- Generations, scans and analyzer runs are not elapsed time. Time-based rules use
  wall-clock time, and event bursts must not speed them up.
- Keep existing databases working. Schema changes follow `pkg/store`.

## Security and sensitive data

- Never log, expose or persist secrets, credentials or tokens.
- Do not cache Secrets, ConfigMaps or other sensitive resources without a real
  consumer.
- AI analysis and log transmission are off by default. A provider request is made
  only when an operator asks, and only through the server-side disclosure rules
  and their preview and approval steps.
- Log bodies are not written to SQLite or application logs.
- Use synthetic data and generic environment names in tests and documents unless
  correctness needs exact ones. Keep internal corporate identifiers out of
  committed files unless explicitly required.
- Do not tune diagnosis against the held-out evaluation set.

## Performance and external data

- Baseline, change, measure, then optimize further. Do not optimize unmeasured
  problems unless the architecture requires it, and add caching, routing or
  selective invalidation only on evidence.
- Do not deep-copy object graphs or reacquire data defensively.
- External data such as cloud pricing is separate from Kubernetes acquisition. It
  keeps its own freshness and TTL, its cache outlives analysis generations, and
  event frequency does not drive its refresh unless explicitly designed.

## Validation

Validate in proportion to what the change can break. Pick the level that matches
the work, then raise it only where the risk rules below require. State the level
in the report.

### Levels

| Level | When | Run |
|---|---|---|
| L0 | Documentation, comments and other files that no build or test reads | `git diff --check`; check the links, paths and commands the edit mentions. No Go commands. |
| L1 | An individual fix or other narrow change | The regression test and the focused tests for the changed behavior; `gofmt -l` on changed Go files. |
| L2 | A completed feature component | L1, plus tests and `go vet` for the affected packages and the packages whose behavior depends on the change. |
| L3 | Milestone completion or integration | `go test ./...`, `go vet ./...`, `go build ./...`; race tests for the concurrent packages changed in the milestone. |
| L4 | Release, or a change whose risk reaches across the repository | L3, plus `go test -race ./...`, browser tests and every check in `.github/workflows/ci.yml`. |

Templates, embedded assets, test fixtures, manifests and version files are read
by builds or tests, so changing them is not L0. Some documents are too: after
editing `README.md` or a page it links, run
`go test ./cmd/opscart-dashboard -run ReadmeAndDocsLinks`.

A commit does not by itself require L3. Intermediate commits keep the level of
their change.

### Risk rules

These add targeted checks to the current level. They do not by themselves turn a
change into L3 or L4.

| Change touches | Also run |
|---|---|
| Goroutines, locks, channels, caches, informers or other shared state | `go test -race` on the changed package, limited with `-run` to the tests that exercise that state |
| AI disclosure, masking, log evidence, credentials, authentication or cluster isolation | The tests for that boundary, at every level including L1; with `-race` if the path is concurrent |
| Time-based or ordering behavior | The new or changed tests with `-run <name> -count=20` |
| Persistence or schema | `pkg/store` tests, including migration from an older database |
| Page behavior or JavaScript | The browser tests for that page |
| Helm or raw manifests | `helm lint helm/opscart-watcher`, `scripts/check-helm.sh`, `scripts/check-raw-manifest.sh` |
| `go.mod` or `go.sum` | `go mod verify`, `go build ./...`, `go test ./...` |

### Keeping runs narrow

- An isolated change stays isolated. A change inside a self-contained package,
  such as `pkg/compare`, needs that package and any package that imports it, not
  unrelated AI credential race tests.
- A style-only change to a page needs the tests that render that page, or a
  visual check. It does not need the backend suite.
- `cmd/opscart-dashboard` holds many features in one package. At L1 and L2
  select tests with `-run`, as its subsystem file shows.

### Reuse results

- Let Go reuse its test cache. Add `-count=1` only to force a fresh run, for a
  suspected flake or for state the cache cannot see, such as a live service.
- Do not rerun a check that passed on the same code. After a follow-up edit,
  rerun only what the edit can affect.
- Do not repeat L3 or L4 for each commit. Fix a failure with focused runs, then
  run the level once more.
- Do not start race, browser or full-suite runs while another session is running
  them on the same machine.

### Builds

- `go build ./...` from the root writes no binary. Do not overwrite the user's
  local binaries: when a binary is needed, use `go build -o <temporary path>`.
- Do not restart a dashboard the user is running unless asked.

### Honesty

Do not claim validation passed unless the command was actually run successfully.
A skipped or cached result is reported as such. CI may cover less than this
policy, so a green CI run does not replace a required race or browser check.

## Git and shared working trees

- Do not commit, push or force-push unless explicitly asked. Do not create or
  switch branches unless the task requires it.
- Another session or the user may be working on the same branch. Do not assume
  uncommitted changes are yours. No `stash`, `restore`, `reset` or `clean` over
  work you did not create, and do not stop processes you did not start.
- When asked to commit, stage explicit paths, never `git add .` or `git add -A`,
  and review what is staged.
- HEAD may move: record it at the start and check it before reporting.
- Before handing work back, run `git status --short`, `git diff --check` and
  `git diff --stat`, limiting the diffs to your files in a shared tree. Show the
  diff when asked.

## Reporting

Match the report to the change. For L0 and L1, a few lines: what changed, which
files, what ran and its result, and what was deferred.

For L2 and above, also give the design, the purpose of each file and important new
names, tests changed, schema, migration and concurrency impact, `git diff --stat`,
line counts (`wc -l`) of modified and new Go files, and remaining concerns. Give
line counts at any level for a file near the limits above.

Every report states the validation level, separates executed from deferred checks,
and does not hide unresolved issues.
