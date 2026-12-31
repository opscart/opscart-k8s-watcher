# ConfigMap comparison policy

Policy version: `configmap-v1`

`compare.CompareConfigMaps` compares the ConfigMaps of one namespace with those of another, in one cluster or in two. It says which ConfigMaps and keys differ, and never shows a value.

**Status:** the engine and this policy exist. Nothing in OpsCart reads ConfigMaps yet: there is no reader, page, export or RBAC permission. Those come later, disabled by default. Showing values would be a separate opt-in feature with its own security review. Secrets are not compared.

The workload comparison ([Workload-Comparison.md](Workload-Comparison.md)) is separate and unchanged. It compares references to ConfigMaps, not their contents.

## Input

| Part | Source |
|---|---|
| ConfigMaps | One bounded, on-demand read per side, made for this request by a reader outside `pkg/compare` |
| Namespace existence | Each cluster's published `ClusterSnapshot`, as for workloads. Two namespaces of one cluster must use the same snapshot |

The reader creates one `ConfigMapReducer` per request, passes every ConfigMap of both sides through `Reduce` and drops the original. A reduced ConfigMap holds its name, its `immutable` setting and, per key, the name, the field that holds it, whether it is empty, and digests of the value. Digests are HMAC-SHA-256 under a random key that exists only in that reducer. ConfigMaps from two reducers cannot be compared: the request is refused, and so is a ConfigMap of another namespace than its side's.

Every read states its outcome. A request without one is refused, so a forgotten error cannot pass as an empty namespace.

| Read | Meaning |
|---|---|
| `complete` | The whole list was read. It may be empty |
| `partial` | Reading stopped early. What was read is valid, and there may be more |
| `unavailable` | Nothing was read |

The last two need a failure category: one of the acquisition categories, such as `permission-denied`, or `read-limit-reached`. Any other text is refused and not repeated in the error, because it could come from a provider.

A ConfigMap that is known to exist but whose contents could not be read is passed as `Unread`. Leaving it out of a `complete` read would report it as missing.

## Status

ConfigMaps pair by exact name. A generated name such as `app-7d4b9` therefore appears once per side.

| Status | Meaning |
|---|---|
| `unchanged` | Both sides have it, everything was compared, and nothing differs |
| `changed` | At least one difference is proven. `coverage.complete` is false when there could be more |
| `reference-only`, `target-only` | The other side's read is `complete`, its namespace exists, and it does not have the ConfigMap |
| `incomplete` | Both sides have it, no difference was found, and not everything could be compared |
| `not-comparable` | There is no pair, and the evidence does not show that the ConfigMap is missing |

- A pair whose contents were read on both sides is compared in full, also when one of the reads is `partial`. Only the ConfigMaps that were not read are uncertain.
- When both reads fail there are no rows. `completeness` and each side's `read` tell that from two empty namespaces, and `config_map_count` is left out.
- Listing a namespace that does not exist succeeds and returns nothing. The snapshot therefore has to show that the namespace exists; the ConfigMaps that such a side lacks are `not-comparable`.
- A ConfigMap that was read proves its namespace, unless a current namespace inventory does not list it. The two then disagree, and the state is `unverified`.
- The snapshot and the read are not of the same moment. A namespace deleted between them can still make ConfigMaps look missing. Nor are the two reads of one cluster of the same moment; `read_at` shows both times.

### Evidence gaps

`gaps` explains a limited row. A gap with a `key` concerns that key only.

| Reason | Meaning |
|---|---|
| `reference-read-partial`, `target-read-partial` | The side without the ConfigMap was not read to the end |
| `reference-read-unavailable`, `target-read-unavailable` | The side without the ConfigMap was not read |
| `reference-namespace-not-found`, `target-namespace-not-found` | That side's namespace does not exist |
| `reference-namespace-unverified`, `target-namespace-unverified` | Nothing shows whether that side's namespace exists |
| `reference-contents-not-read`, `target-contents-not-read` | The ConfigMap exists there, but its contents are unknown |
| `key-in-data-and-binary-data` | One side holds the key in both fields. The API server rejects that |
| `duplicate-identity` | A side was passed several ConfigMaps of this name. None is compared |

## What is compared

| Content | Rule |
|---|---|
| Key names | Exact |
| `data` and `binaryData` values | Exact bytes |
| The field that holds a key | `data` or `binaryData` |
| `immutable` | Omitted and `false` are equal. A difference makes the row `changed` but is not a changed key |

| Key change | Meaning |
|---|---|
| `reference-only`, `target-only` | Only one side has the key |
| `value-changed` | The bytes differ |
| `moved` | Equal bytes in another field. Variables can only be set from `data` |
| `moved-and-value-changed` | Both |

Each side of a differing key is `absent`, `empty`, `non-empty`, or `ambiguous` when that side holds the key in both fields. An empty value and a missing key are different.

`reference_keys` and `target_keys` count each side's keys and are left out when unknown. `drift` counts differing keys, moved ones as changed, and is left out when no contents were compared. In `coverage`, `keys = compared + unavailable` over the key names of both sides.

### Formatting

A `data` value that differs only in formatting is still `value-changed`. `formatting` then names the difference, where equal bytes after removing it prove that there is no other:

| Formatting | The texts are equal after |
|---|---|
| `line-endings` | CRLF becomes LF |
| `final-newline` | Newlines at the end are removed |
| `trailing-whitespace` | Spaces and tabs at the end of lines are removed |
| `mixed-whitespace` | All of these |

The label does not mean that the difference has no effect. CRLF breaks scripts, and trailing spaces belong to a value in a properties file.

Nothing is parsed. Comments, key or document order, indentation, and `1` or `1.0` in YAML, JSON, XML, properties and scripts are ordinary changed values.

## Not compared

`kube-root-ca.crt` gets no row and is not counted. Kubernetes writes it to every namespace with the cluster's own certificate. `excluded` lists it with `present`, `absent` or `unknown` per side. No other ConfigMap is left out, also not those of other controllers.

`not_compared` lists `generated-metadata` (UID, versions, timestamps, managed fields, owners) and `labels-annotations-selectors`. The last-applied annotation can hold a copy of all values, so annotations are not read at all.

## Disclosure

A result holds cluster, namespace, ConfigMap and key names, counts, states and times. It holds no value, digest, length or Kubernetes object, and errors and logs do not either. An input holds digests but no values, and does not show them when it is formatted or encoded.

Limits:

- Names are shown. A secret used as a ConfigMap or key name is visible.
- A result says whether two values are equal, empty, or differ in formatting only. Someone who can write one side can use that to test guesses about the other.
- The reader has every value in memory until it has reduced the page. Go does not erase freed memory. Dropping values shortens their exposure and does not remove the risk of reading them.

## Changing the policy

Increase the policy version when a status, a counting rule, a formatting rule or the exclusions change. Every identifier above is checked against the code by a test, and another test fails when a Kubernetes API upgrade adds a ConfigMap field that nobody has decided about.
