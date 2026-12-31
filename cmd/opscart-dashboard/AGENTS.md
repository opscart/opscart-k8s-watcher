# Dashboard instructions

Adds to the [root AGENTS.md](../../AGENTS.md). For AI, disclosure, preview or
redaction files also read
[pkg/aianalysis/AGENTS.md](../../pkg/aianalysis/AGENTS.md); for investigation and
diagnosis files also read
[pkg/logsignal/AGENTS.md](../../pkg/logsignal/AGENTS.md).

## Structure

- Pages are Go templates in `templates/` with CSS and JavaScript in `static/`,
  embedded in the binary. There is no frontend build step or framework.
- Pages share `base.html` and `sidebar.html`. Change shared navigation there, and
  keep the selected cluster and existing URLs, query selectors and back links
  working.
- Each cluster has its own state and runtime. Read a cluster's published scan
  under its lock; a page load does not add Kubernetes reads that the shared
  snapshot already answers.

## Rendering and safety

- Treat resource names, event messages and log text as hostile: render through
  `html/template`, and set text, not markup, from JavaScript.
- Owned pages request nothing from another host, fonts included.
  `external_resources_test.go` enforces this.
- Show unknown, stale and unavailable states as such, never as zero or healthy.
- Exports neutralize spreadsheet formula injection in text cells (`safeCell`,
  `safeSpreadsheetText`). CSV, XLSX and HTML share one column contract; keep them
  consistent.
- Every route except the health check stays behind authentication.
- Keep pages usable by keyboard, with visible focus and labelled controls, and
  check narrow as well as wide layouts.
- A change to War Room AI instructions, response schema or evidence requires
  bumping `warRoomAIContractVersion`, so old cached results are not shown as
  current.

## Validation

This package holds many features, so the whole suite is expensive. At L1 and L2,
select tests with `-run`, for example by the test files of one feature:

```bash
go test ./cmd/opscart-dashboard -run "^($(grep -ho '^func Test[A-Za-z0-9_]*' \
  cmd/opscart-dashboard/capacity_*_test.go | awk '{print $2}' | paste -sd'|' -))$"
```

Run the whole package at L2 only for code the features share, such as server
setup, cluster runtime or disclosure.

Browser tests need `OPSCART_BROWSER_TESTS=1` (`OPSCART_CHROME` selects the
binary). Run those for the page whose behavior or JavaScript changed.

## Local binary

A local `opscart-dashboard` binary may exist here or at the root and may be in
use. Never run a plain `go build` inside this directory; use
`go build -o <temporary path>`.
