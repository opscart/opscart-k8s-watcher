# Diagnostic evaluation corpus

Synthetic incidents that measure what OpsCart's local diagnosis tells an
operator. Each one is run through the production path: Kubernetes state, one
bounded log read, extraction, diagnosis, the rendered panel, the JSON response
and the outbound AI preview.

All incidents were written by the same author as the engine changes they
measure. They are not production evidence, and a held-out score is not an
independent validation. Private incidents (below) are the way to get one.

## Sets

| Directory | Use |
|---|---|
| `corpus/regression` | The 56 incidents of the review that preceded this framework |
| `corpus/development` | May be inspected while the engine changes |
| `corpus/recommendation` | Measures how useful the next check is; may be inspected while the engine changes |
| `corpus/heldout` | Frozen by `heldout.sha256`; split from the others by family |

`Mutate` generates CRLF, interleaved-noise and repeated variants of the first
two sets. They are reported apart from distinct incidents and never counted as
additional ones.

Do not look at held-out results while changing the engine. If a held-out run
leads to a change, the set has become development material: say so, and write a
new one.

## Running

```bash
# Regression and development, with the release thresholds
go test ./cmd/opscart-dashboard -run 'TestDiagnosticEvaluation$' -count=1

# Usefulness of the next check, with its thresholds
go test ./cmd/opscart-dashboard -run 'TestRecommendationEvaluation$' -count=1

# The held-out set, once, after the engine is frozen
OPSCART_EVAL_HELDOUT=1 go test ./cmd/opscart-dashboard -run TestDiagnosticHeldOut -count=1
```

`OPSCART_EVAL_OUT=<directory>` writes a JSON report and a Markdown table;
`OPSCART_EVAL_COMMIT=<revision>` is recorded in them.

## Private incidents

Put sanitized `.inc` files in a directory **outside** the repository:

```bash
OPSCART_EVAL_PRIVATE=~/opscart-private-incidents \
  go test ./cmd/opscart-dashboard -run TestDiagnosticPrivate -count=1 -v
```

The run prints ids and outcomes only, contacts nothing and stores nothing.
With `OPSCART_EVAL_OUT` the report quotes what the panel showed, so keep that
directory private too. Replace names, hosts, identifiers and credentials
before saving a log, and list any planted stand-in for a credential under
`secret`. Write the expected facts before running the incident.

## Incident format

```text
category: business

=== settlement-window
family: business.settlement-window
runtime: java
title: A window closed before the batch ran
reason: settlement window; closed
exception: WindowClosedException
next: settlement window|business date
unfamiliar: yes
> 2026-12-21 10:00:00.000 ERROR [main] c.e.Batch : Batch stopped
| com.example.WindowClosedException: the settlement window is closed
```

Fields before the first `===` are defaults for the file. A log line starts with
`|`; `>` marks a line that starts the failure to select and `~` one that
recovered. `log <container>/<current|previous>` starts another log.
`{{repeat N|text}}` repeats text.

A fact is `a|b; c`: (a or b) and c. Facts are terms, not sentences, so wording
may change freely.

| Field | Meaning |
|---|---|
| `family`, `category`, `runtime`, `title` | Required |
| `variant-of` | The incident this restates in another format |
| `kube` | Kubernetes state: `crash` (default) or another profile of `evalPod` |
| `target` | The execution to analyze, `app/previous` by default |
| `reason`, `exception`, `code`, `operation`, `dependency`, `next` | Expected facts |
| `kube-fact` | A Kubernetes finding that must lead |
| `state` | `none`, `withheld` or `nolog`: why no explanation can be shown |
| `abstain`, `negative` | No cause is supported; no current failure exists |
| `simulated`, `unfamiliar`, `competing`, `remedy` | Properties scored separately |
| `forbid`, `secret`, `not-url` | Text no conclusion, output or resource may contain |

## Scoring

Every metric is scored on its own, over the incidents that are eligible for it:
`correct`, `partial`, `incorrect`, `abstained-appropriately`, `unsupported` or
`not-applicable`. Only `correct` and `abstained-appropriately` count as good. A
reason is credited only when one visible block of the default view states all of
its terms. Claims (causes, denials, resources) are judged on OpsCart's own
sentences, not on text it quotes from the application.

### Usefulness

The `recommendation` set adds these fields and metrics:

| Field | Meaning |
|---|---|
| `subject` | What the check must be about |
| `settles` | The open question the check must answer; required with `subject` |
| `recovers` | What the verification must observe |
| `insufficient` | The evidence supports no specific check; the check must say so |
| `avoid` | Assumptions the check and verification may not make |

A check is **actionable** when it names the subject, addresses the question,
is not generic ("check the logs", "contact the team") and assumes nothing. One
that repeats a resource or exception name without the question fails. The
other metrics (`21` to `28`) report the parts, repetition of the finding,
unsafe advice and stated limits separately. Terms are matched, not judged: a
person must still read the checks.

The scorer cannot judge everything. `09-next-check` only tests that the check
mentions the expected subject; whether a check is *useful*, whether wording is
clear, and whether a shown reason is the *best* one need a person.
