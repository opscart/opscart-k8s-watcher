# AI analysis instructions

Applies to `pkg/aianalysis` and the dashboard's AI and disclosure code. Adds to
the [root AGENTS.md](../../AGENTS.md). What may leave the cluster is defined in
[docs/AI-Investigation.md](../../docs/AI-Investigation.md).

## Sending

- The package contract is provider neutral. Provider specifics stay in their own
  adapters.
- No provider call without an operator's request. Preview makes none.
- Where approval is required, send exactly the request that was previewed. The
  browser cannot supply free text or substitute evidence.
- Defaults deny: the zero value of log transmission sends nothing, and the zero
  disclosure mode masks identifiers whole. Neither mode shows part of a
  credential.
- Remote providers need HTTPS and redirects are refused. Plain HTTP is only for an
  explicit loopback test setting.
- The API key stays in memory: never log, render or persist it.

## Responses

- Model text is untrusted. Keep the validation that withholds unauthorized actions
  and unsupported causal claims: remove them, do not annotate them.
- A fixed response ceiling bounds cost.
- A change to instructions, schema or validation must bump the cache contract
  version in the dashboard so old results are not shown as current.

## Changing disclosure

- Changes to what is sent need disclosure tests and a matching documentation
  update, with synthetic data only.
- Sanitization is best effort. Do not describe it as guaranteed.

## Validation

Run the disclosure, masking and credential tests at every level, including L1.
Never run `OPSCART_RUN_LIVE_*` tests unasked.
