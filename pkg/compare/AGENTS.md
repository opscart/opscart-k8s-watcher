# Workload comparison instructions

Adds to the [root AGENTS.md](../../AGENTS.md). The authoritative policy is
[docs/Workload-Comparison.md](../../docs/Workload-Comparison.md); read it before
changing what is compared, normalized, protected or counted.

## Purity

`Compare` is a pure function of two published snapshots. It makes no Kubernetes
or AI call, keeps no state, logs nothing and never modifies a snapshot object. A
`Result` holds only projected fields. Two namespaces of one cluster use the same
snapshot instance.

## Matching and evidence

- Workloads pair by kind and exact name. Derive nothing from names.
- Report a workload as missing only from a current inventory in a namespace shown
  to exist. Otherwise it is not comparable. Never claim a match on missing
  evidence.
- Do not use the cluster's aggregate acquisition state.
- Configuration and health are separate results.

## Normalization

Compare values as the API server returned them. Treat as equal only what the
policy lists; do not guess defaults or resolve image short names.

## Protected values

- Results never hold a secret-bearing value, a Kubernetes object or a hash of a
  protected value. Protected fields report only that they differ.
- A field without a rule is protected.

## Stability

- Output order is deterministic.
- A new field needs an ID, a rule in `policy.go`, a row in the policy document and
  a case in `fields_test.go`. Changing a field ID, counting rule or normalization
  requires a new policy version.
- A Kubernetes API upgrade fails the field-coverage test until each new field is
  decided. Decide it; do not silence the test.

## Validation

This package and its importers are enough for a change here. A test reads the
policy document, so editing it is not L0: run this package's tests. Run the disclosure
tests for any change to projected values.
