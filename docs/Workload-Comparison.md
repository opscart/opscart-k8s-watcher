# Workload comparison policy

Policy version: `v1`

`pkg/compare` compares the Deployments, StatefulSets and DaemonSets of one namespace with those of another, in one cluster or in two. It reads two published `ClusterSnapshot`s and returns a `Result`. It makes no Kubernetes call, stores nothing and uses no AI. The dashboard's Compare page and its exports show that result; no CLI command does.

This document defines what a result means. `pkg/compare/policy.go` holds the same field list, and a test keeps both in step.

## Dashboard

**Compare** in the sidebar (`/compare`) compares any two namespaces of the configured clusters. Choose both sides; nothing is inferred from names, and a namespace cannot be compared with itself. The URL holds the selection and filters, so it can be bookmarked and shared with anyone who can sign in to the dashboard.

The page compares the latest snapshots the dashboard already holds. It starts no scan and makes no Kubernetes call. **Refresh** compares the newest snapshots again; nothing refreshes by itself.

| Page status | Engine result |
|---|---|
| Unchanged | paired, `match` |
| Changed | paired, `different`. Marked *partial* when some fields could not be compared |
| Reference only, Target only | `reference-only`, `target-only` |
| Incomplete | paired, `incomplete` |
| Not comparable | `not-comparable` or `ambiguous` |

The summary counts the whole comparison, and each row has one status. A value reads **Not set** (the side does not declare the field), **Missing** (the workload or item is not there), **Protected** (declared and deliberately not shown), **Unknown** or **Unavailable** (the evidence does not show it). Health is never part of the status; it is in a row's details and the health filter, worded **Health agrees**, **Health differs** or **Health unknown**.

The main table names a difference briefly, such as *Image tag* or *Secret reference*, and adds the variable, volume or container only where the name would otherwise be ambiguous. With several differences it shows the first one and its values, and how many more there are. Details and exports keep every field and its full location. Changed values are tinted by side, in addition to the status and column headings.

A cluster name that does not fit its closed selector loses its middle and is shown in full underneath. Names from `--clusters-config` are used as they are; no alias is derived from a name.

### Filters

A row must pass every filter. Filters narrow the rows shown and exported, never what is compared or counted.

| Filter | Keeps |
|---|---|
| Filter workloads | Names containing the text, ignoring case |
| Kind, status | Rows of that kind or status |
| Health | Rows whose health agrees, differs or is unknown between the two sides |
| Changed field | Rows with a difference in that field |
| Differences only | Changed, reference-only and target-only rows. It hides incomplete and not-comparable rows, which are not established differences, and says how many |

Filtering applies as you type, about 300 ms after the last keystroke, and on Enter. It replaces the results and keeps the keyboard focus and the URL in step; without scripts an Apply button reloads the page. The top bar’s search is the fleet search and is not affected. The top bar’s cluster switcher is hidden here, and comparing does not change the cluster the other pages show.

Rows are sorted differences first, or by name or kind. A page holds 20, 50, 100 or 200 rows.

### Export

**Excel** (`.xlsx`: Summary, Workloads and Differences sheets) and **CSV** (one record per differing field, per field that could not be compared, and per workload with neither) contain every row that passes the filters, on all pages. They include the scopes, generation time, policy version and evidence availability, and protected values stay protected. Text that a spreadsheet could run as a formula is prefixed with `'`.

An export recomputes the comparison and writes it only if what you reviewed still holds:

| Changed since the page was shown | Export |
|---|---|
| Evidence availability of a resource kind, or a namespace state | Refused |
| Configuration, pairing or coverage of any workload, including filtered-out ones | Refused |
| Runtime health, without a health filter | Written, with health as of the export |
| Health of the workloads a health filter keeps, or which workloads it keeps | Refused |
| Health of workloads that stay outside a health filter | Written |

A refusal saves no file. The page says which of these changed and offers Refresh. Runtime health in a file is read when the file is made: the CSV column **Runtime health read at** and the workbook's Summary sheet give that time, and it can differ from the health you reviewed.

## Request

- Each side is a cluster, a namespace and that cluster's snapshot. The namespaces are paired explicitly; nothing is derived from names.
- Two namespaces of one cluster must use the same snapshot instance. Otherwise a change between two snapshots would look like drift.
- A missing snapshot is allowed and makes that side unknown.
- Take the snapshot once per comparison. Its generation does not identify a result, because a quiet publication can change DaemonSets and availability within one generation.

## Evidence and pairing

Workloads pair by kind and exact name. The side that lacks a workload has to prove it: its namespace must exist (see Namespaces), and the kind's availability there decides the rest:

| Availability of the side without the workload | Pairing |
|---|---|
| `CURRENT`, also when the inventory is empty | `reference-only` or `target-only`, if the namespace exists |
| `RECOVERING`, `STALE` | `not-comparable` |
| `PENDING`, `UNAVAILABLE`, `NOT_COLLECTED`, `NO_SNAPSHOT` | `not-comparable`; objects of a list that is still loading are ignored |

- Several workloads with one identity on a side make the row `ambiguous`. None of them is compared.
- The cluster's aggregate acquisition state is not used. It answers for kinds that a comparison does not read.
- When the side that has the workload is not current, the row keeps its pairing and lists the reason.
- "Missing" means missing from a current inventory at the snapshot's time.
- A kind stops being `CURRENT` as soon as acquisition sees its watch fail: a watch request returns an error, such as a refused connection or HTTP 429, or the stream reports one, such as 410 Gone, or closes in under a second without an event. It is `RECOVERING` until a new watch runs and a separate LIST proves that the inventory caught up, so nothing is reported as missing or matching from it. A routine watch renewal changes nothing.
- If watch requests keep failing, the kind becomes `STALE` with a failure category. That is also when a required kind makes the cluster's aggregate state `DEGRADED`: within `Liveness.DetectionBound`, about a minute by default. An error that client-go does not retry, such as 403, does both at once.
- Two interruptions are seen late. Until then the kind stays `CURRENT`, so a workload created in that time can be reported as missing, a deleted one as present, and a changed one as matching:
  - **Retries inside client-go.** Its REST client repeats a watch request up to 10 times before it reports a 429 or 5xx that has a `Retry-After` header, or a reset or timed-out connection. That takes about 10 seconds with a delay of one second, and longer if the server asks for more or attempts time out.
  - **Silent interruptions.** When nothing fails, there is no error to see. A lost connection to the cluster is found by the contact check within `Liveness.DetectionBound`. A single stream that stays open but stops delivering is found only when the watch times out, after 5 to 10 minutes.

### Namespaces

`reference.namespace_state` and `target.namespace_state` say whether each namespace exists. The `Namespaces` entry of `evidence` gives the inventory's availability and failure. No extra Kubernetes request is made.

| State | Condition |
|---|---|
| `exists` | A current namespace inventory lists it, or a current workload inventory holds a workload in it |
| `not-found` | A current namespace inventory does not list it |
| `unverified` | The namespace inventory is recovering, stale, pending, unavailable (such as permission denied) or not collected, and no current workload proves the namespace. Also when a current namespace inventory does not list a namespace that holds workloads, which happens for a moment because kinds are watched separately |

- A workload that a `not-found` or `unverified` side lacks is `not-comparable`, never `reference-only` or `target-only`. The reason is `reference-namespace-not-found`, `target-namespace-not-found`, `reference-namespace-unverified` or `target-namespace-unverified`.
- Such a row has no coverage: nothing was compared.
- Pairs are not affected. Both workloads were seen, so a pair is limited only by the availability of the kinds it reads, and it can still match.
- `workload_count` is the side's number of workloads of the compared kinds. With `exists`, 0 means an empty namespace. It is left out when one of the kinds is not current, because the number is then unknown.
- A comparison with a namespace that does not exist is a valid result and not an error. Consumers should show the state before the rows.

## Status

| Configuration | Meaning |
|---|---|
| `match` | Every applicable field was compared on current evidence, and none differs |
| `different` | At least one field differs. `coverage.complete` is false when evidence was missing |
| `incomplete` | No difference was found, but evidence was missing |
| `not-comparable` | There is no pair |

A match covers only the fields below. A difference does not say which side is right, and is not a defect by itself.

## Counting

One field is one field ID at one location, such as `image.tag` of container `app`.

- A field that neither side declares is not applicable and is not counted. Booleans and integers that always have a value always count.
- `applicable = compared + unavailable` and `compared = matching + different`.
- A missing container, probe, variable, volume, item or mount is one difference. Its own fields are then not applicable.
- Another strategy type, probe type, variable source or volume source is one difference. The fields that belong to only one type are then not applicable.
- A container that moves between regular, init and sidecar is one `container.type` difference, and its fields are not compared.
- An image is compared by its parts, so a new registry and a new tag are two differences. The split loses nothing: two references are equal exactly when all parts are. Both full references are attached as context and not counted.

## Fields

*Conditional* fields are compared only under the condition given. *Protected* fields are compared, but a result says only that they differ.

| Fields | Notes |
|---|---|
| `scaling.mode` | Static, or autoscaled by an HPA. See Replicas |
| `scaling.replicas` | Conditional: both sides are static |
| `strategy.type`, `strategy.min_ready_seconds`, `strategy.revision_history_limit` | Every kind |
| `strategy.progress_deadline_seconds`, `strategy.paused` | Deployment |
| `strategy.max_surge`, `strategy.max_unavailable`, `strategy.partition` | Conditional: same strategy type. `25%` and `1` always differ |
| `statefulset.service_name`, `statefulset.pod_management_policy` | StatefulSet |
| `pod.service_account_name`, `pod.automount_service_account_token`, `pod.restart_policy` | An unset token setting differs from `true`: it defers to the service account |
| `pod.init_order` | Conditional: both sides share two or more init containers or sidecars. Their relative order |
| `container.presence`, `container.type`, `container.restart_policy` | Matched by name within regular, init and native sidecar containers |
| `container.command`, `container.args` | Protected, ordered |
| `image.registry`, `image.repository`, `image.tag`, `image.digest`, `image.pull_policy` | As declared |
| `image.reference` | Conditional and protected: replaces the parts when a reference cannot be parsed |
| `resources.requests.cpu`, `resources.requests.memory`, `resources.requests.ephemeral_storage`, `resources.requests.other` | Numeric. `other` is one field per extended or huge page resource |
| `resources.limits.cpu`, `resources.limits.memory`, `resources.limits.ephemeral_storage`, `resources.limits.other` | As for requests |
| `probe.presence`, `probe.handler` | For each of liveness, readiness and startup |
| `probe.initial_delay_seconds`, `probe.period_seconds`, `probe.timeout_seconds`, `probe.success_threshold`, `probe.failure_threshold`, `probe.termination_grace_period_seconds` | |
| `probe.port`, `probe.host` | Conditional: same handler type. A port named `8080` differs from port 8080 |
| `probe.http_path`, `probe.http_scheme`, `probe.http_header` | Conditional: HTTP. Header names. A path with credential syntax is protected, see Disclosure |
| `probe.http_query`, `probe.http_header_value` | Conditional and protected |
| `probe.exec_command` | Conditional and protected, ordered |
| `probe.grpc_service` | Conditional: gRPC |
| `env.presence`, `env.source` | Names, and whether a value is literal or which kind of reference it is |
| `env.value` | Conditional and protected: both are literals |
| `env.configmap_name`, `env.configmap_key`, `env.secret_name`, `env.secret_key`, `env.optional` | Conditional: same reference type. References only |
| `env.field_path`, `env.field_api_version`, `env.resource_container`, `env.resource_name`, `env.resource_divisor` | Conditional: same reference type |
| `env.duplicates` | Conditional and protected: a name is declared more than once |
| `env.order` | Conditional: a literal uses `$(NAME)` of another variable |
| `env_from.source`, `env_from.optional`, `env_from.order` | Type, name and prefix |
| `volume.presence`, `volume.source` | |
| `volume.configmap_name`, `volume.secret_name`, `volume.optional`, `volume.default_mode`, `volume.key_selection` | Conditional: ConfigMap and Secret volumes |
| `volume.item_presence`, `volume.item_key`, `volume.item_mode` | Conditional: both sides select keys. Matched by path |
| `volume.pvc_claim_name`, `volume.pvc_read_only` | Conditional: claim volumes |
| `volume.details` | Conditional and protected: every other source type, compared as a whole |
| `mount.presence`, `mount.volume`, `mount.read_only`, `mount.sub_path`, `mount.sub_path_expr` | Matched by mount path |

## Normalization

Values are compared as the API server returned them. Whether a value was written in a manifest or filled in as a default is unknown and is not guessed. Only these are treated as equal:

- quantities with the same numeric value (`1000m` and `1`, `1024Mi` and `1Gi`); `1G` and `1Gi` differ, and a zero differs from an absent value;
- an omitted service account and `default`; an omitted replica count and 1; an omitted `optional` and `false`; an omitted gRPC service and the empty one; an omitted resource divisor and 1;
- HTTP header names in different case;
- another order of regular containers, volumes, items, mounts, headers with different names, and variables that do not use each other.

Not treated as equal: `nginx` and `nginx:latest`, or `library/nginx` and `docker.io/library/nginx`. What a short name resolves to depends on the node.

### Variables

Kubernetes expands `$(NAME)` in a literal from the variables declared before it. Order therefore matters exactly where a use sees another declaration of `NAME`, and only that is an `env.order` difference. Variables declared more than once match when all declarations are equal in order, differ when the last ones differ, and are unavailable otherwise.

A later `envFrom` source overrides an earlier one. The keys are not known here, so any change of the relative order is a difference. Sources that only one side has are paired in order: a renamed ConfigMap is one difference.

## Replicas

An autoscaler owns a workload when its target names the API group `apps`, the kind and the name in the same namespace.

| Sides | Result |
|---|---|
| Both static | Counts are compared |
| Both autoscaled | `scaling.mode` matches. Counts are shown as information, and `autoscaler-configuration` is listed as a limitation |
| One autoscaled | `scaling.mode` differs. Counts are not compared |
| Autoscaler inventory not current, several autoscalers, or a target without an API group | `scaling.mode` is unavailable. No drift is claimed |

Ownership is configuration. It does not show that autoscaling works. Other controllers that change replicas directly are not recognized. The number of nodes a DaemonSet runs on is never drift.

## Health

Health is separate from configuration and uses the workload's own status only.

| State | Meaning |
|---|---|
| `ready` | The current specification is rolled out, and every desired Pod is ready and available |
| `progressing` | A rollout or scaling is under way, or ready Pods are not available yet |
| `degraded` | Some desired Pods are ready, or an update exceeded its deadline |
| `down` | Pods are desired, none is ready, and no rollout is visible |
| `scaled-to-zero` | No Pods are wanted |
| `no-eligible-nodes` | A DaemonSet that no node should run |
| `unknown` | The inventory is not current, or the controller has not observed the current specification |

`same` means the same state on both sides, not healthy. Two workloads that are both down are the same. StatefulSets and DaemonSets report no rollout deadline, so a stuck rollout of theirs stays `progressing`.

## Not compared

Every result lists these categories. `coverage.limitations` repeats those that a workload's compared fields lead to: `autoscaler-configuration`, `configmap-contents`, `secret-contents`, `volume-source-details` and `volume-claim-templates`. The other categories apply without being repeated, also when a workload uses them.

| Category | Content |
|---|---|
| `generated-metadata` | UID, versions, managed fields, timestamps, generation, hashes, revisions, restart and last-applied annotations, generated Pod and ReplicaSet names, container IDs, IPs, nodes, event counters |
| `labels-annotations-selectors` | All labels, annotations and selectors |
| `autoscaler-configuration` | HPA bounds, metrics and behavior |
| `scheduling` | Affinity, node selection, tolerations, spreading, priority, runtime class |
| `security-context` | Pod and container security contexts |
| `pod-network-and-host` | DNS, host namespaces, host names |
| `pod-lifecycle` | Termination grace period, deadlines, readiness gates |
| `image-pull-secrets` | |
| `container-ports` | |
| `container-lifecycle-and-terminal` | Lifecycle hooks, working directory, termination message, resize policy, stdin and TTY |
| `devices-and-resource-claims` | Block devices and dynamic resource claims |
| `mount-propagation` | |
| `volume-source-details` | Which detail differs in a source type covered by `volume.details` |
| `volume-claim-templates` | StatefulSet claim templates and their retention |
| `statefulset-ordinals` | |
| `runtime-image-digests` | Equal tags do not prove equal images |
| `configmap-contents`, `secret-contents` | Equal references do not prove equal contents, or that the object exists |
| `historical-metrics` | |

## Disclosure

A result can be shown or exported as it is. It holds names, references, quantities and settings, and never a Kubernetes object, a literal variable value, a header value, a command, a query string, an annotation, an unsupported volume source, or a hash of any of these. Two different protected values look the same in a result; being listed as a difference is what separates them. A field without a rule is protected.

Kubernetes accepts any text in a probe's path, host and gRPC service and in mount paths. Text with the syntax that carries credentials in a URL (`@`, `=`, `?`, `&`, `;`, `#`, `://` or percent-encoding) is therefore protected in every field, and a mount or item path with it is replaced by a numbered stand-in. A secret without such syntax, such as a token that is a path segment or an image tag, cannot be recognized and is shown.

## Changing the policy

Give a new field an ID, a rule in `policy.go`, a row here and a case in `fields_test.go`. Increase the policy version when a field ID, a counting rule or a normalization changes. `TestEveryAPIFieldIsComparedOrExcluded` fails when a Kubernetes API upgrade adds a field that nobody has decided about.
