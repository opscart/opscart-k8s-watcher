# Diagnosis and log analysis instructions

Applies to `pkg/logsignal`, `pkg/investigation`, `pkg/diageval` and the
dashboard's investigation and diagnosis code. Adds to the
[root AGENTS.md](../../AGENTS.md).

## Findings

- Findings rest on collected evidence. Correlation does not prove cause, and a
  missing fact is stated as missing.
- Keep a signal attributed to the cluster, Pod, container and run it came from.
- `pkg/investigation` is pure: it reads no cluster, log or provider and executes
  nothing. It proposes at most one next check.
- `pkg/logsignal` reads no cluster, setting or provider and sends nothing. Callers
  decide whether logs may be read or anything derived may be transmitted; local
  interpretation never depends on the outbound policy.

## Protecting content

- No function returns a raw line. Results are fixed labels, counts, times,
  statuses and allowlisted, sanitized tokens.
- The application's reported reason is for local display only: redact first,
  bound second, withhold if it cannot be made safe. Do not store, cache, log or
  send it to a provider.
- Mask credentials before parsing, so a parser cannot separate a value from its
  label.
- Excerpt functions never return source code, argument lists, object properties or
  environments.

## Evaluation corpus

- Rules and commands:
  [pkg/diageval/testdata/README.md](../diageval/testdata/README.md). The tests run
  in `cmd/opscart-dashboard`.
- The held-out set is frozen by `testdata/heldout.sha256`. Do not read its results
  while changing the engine. If a held-out run leads to a change, say so: that set
  is now development material.
- Do not edit expectations or thresholds to make a change pass.
- The incidents are synthetic and self-written: a score is not independent
  validation. Private incidents stay outside the repository.

## Validation

Run these package tests and the dashboard tests that consume the changed behavior.
A change to extraction or diagnosis also runs the regression and recommendation
evaluations. Credential masking changes run the credential and disclosure tests at
every level.
