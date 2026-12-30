# AI investigation

AI Analysis is an optional second opinion on an active finding. It is separate from **OpsCart Intelligence**, the local diagnosis on the Evidence tab, which needs no AI provider. The operator decides whether to request an analysis and whether to act on it. OpsCart does not change the workload.

## Local analysis and AI analysis

| | OpsCart Intelligence | AI Analysis |
|---|---|---|
| Where it runs | In the dashboard | At the configured provider |
| Default | On | Off |
| Starts when | An investigation opens (Kubernetes evidence), or an operator selects **Analyze logs locally** | An operator selects **Generate**, **Investigate** or **Refine analysis** |
| Reads container logs | Only on **Analyze logs locally**, one container run | Only when the settings below permit it |
| Sends data to a provider | Never | Yes |

Local log analysis does not itself start an AI provider request, and the local diagnosis and the reported reason it shows are not added to one. An AI request selects its own evidence.

The Evidence page, OpsCart Intelligence, supporting evidence and CLI use the local
diagnostic policy. Enabling AI or changing the log transmission setting does not
change their treatment of operational identifiers. Local derived diagnostics
continue to protect recognized credential values. The raw log viewer keeps its
existing access controls.

**Scan evidence prepared locally** also uses local identifiers. The provider
preview shows a separate copy with external masking applied. **Evidence used for
this result** keeps that same provider copy so the citations remain accurate.

## Settings

| Environment variable | Helm value | Default | Effect |
|---|---|---|---|
| `OPSCART_LOGS_ENABLED` | `logs.enabled` | `true` | Whether the dashboard may read container logs for the log viewer, local analysis or AI evidence. An invalid value disables log reads. |
| `OPSCART_AI_ENABLED` | `ai.enabled` | `false` | Whether AI Analysis is available. While it is off, the settings below have no effect. |
| `OPSCART_AI_LOG_TRANSMISSION` | `logs.transmission` | `off` | The most log-derived data a request may carry: `off`, `signals` or `excerpts`. |
| `OPSCART_AI_DISCLOSURE_MODE` | `ai.disclosureMode` | `strict` | How identifiers in an excerpt are masked: `strict` or `balanced`. See [Disclosure modes](#disclosure-modes). |
| `OPSCART_AI_INCIDENT_EVIDENCE` | `ai.incidentEvidence` | `false` | Whether a request may include live pod state, configuration, events and volume claim lookups. Required for excerpts. |

The defaults are the same for a standalone dashboard, the Helm chart and `deploy/dashboard.yaml`. With AI enabled, an invalid value for any AI setting stops startup. Restart the dashboard after a change.

### How the settings combine

With `OPSCART_LOGS_ENABLED=true`:

| Log transmission | Incident evidence `false` | Incident evidence `true` |
|---|---|---|
| `off` | **Generate** sends the published scan and incident history. No log-derived data. | **Investigate** adds live incident evidence. No log-derived data. |
| `signals` | As `off`. After an analysis, **Investigate deeper** can send log signals. | As `off`. Signals are not sent and **Investigate deeper** is hidden. |
| `excerpts` | As `signals`. No excerpt is sent. | **Preview evidence** collects up to one sanitized excerpt from one container run. **Approve and investigate** sends the preview. **Investigate deeper** is hidden. |

With `OPSCART_LOGS_ENABLED=false`, no combination reads or sends logs.

**Signals** are fixed categories, such as a connection refusal or an uncaught exception, with counts and inspection metadata. They contain no log lines. **Investigate deeper** reads the logs and shows the detected signals first, without a provider call. **Refine analysis** approves the exact request shown in the dialog. Only actionable categories, their counts and fixed inspection metadata accompany the existing evidence. Local unclassified markers and the number of lines inspected are excluded. An unclassified error marker alone is not enough to refine.

**Excerpts** contain sanitized text from the log.

## Enable incident evidence

Enable AI and configure the provider and model. AI log transmission is off by default for every provider, including private models. To allow incident excerpts, set the quoted Helm value `logs.transmission: "excerpts"` (or `OPSCART_AI_LOG_TRANSMISSION=excerpts`), enable `ai.incidentEvidence` and keep `logs.enabled=true`. To allow only structured signals, set `"signals"` and leave `ai.incidentEvidence=false`. Upgrades do not infer sharing permission from legacy settings. See the [Helm setup and configuration values](../helm/opscart-watcher/README.md#ai-analysis).

## Provider transport

Set `OPSCART_AI_BASE_URL` or Helm `ai.baseURL` to an approved HTTPS endpoint.
This includes private gateways, cluster services and on-premises models.
Migrate any remote HTTP endpoint before enabling AI with this version.
Use a certificate covering the configured host and install any private CA in
the dashboard runtime trust store. Startup validates configuration locally.
The TLS handshake verifies the certificate when sending a request. Redirects
are refused. Review the destination and any onward forwarding separately.

For a local OpenAI-compatible mock only, explicitly set
`OPSCART_AI_ALLOW_LOOPBACK_HTTP=true` and use a URL such as
`http://127.0.0.1:19999/v1`. Only literal `127.0.0.1` and `[::1]` with an
explicit port qualify. This sends the key and evidence in cleartext to the
local listener. Use a dummy key and synthetic data. Local HTTP bypasses
proxies and displays a warning at startup and in evidence previews.
Unset the flag after testing. Azure Foundry always requires HTTPS.

## Preview the outgoing request

In **AI Analysis**, select **Preview evidence** to inspect the provider, destination
origin, model, workload identifiers and incident details. Expand **Full outbound
request** to see the JSON that would be sent. The provider
URL path and authorization headers stay private. Preview makes no provider call.
With incident evidence disabled, preview uses the published scan and incident
history without fetching live logs.

Structured-only generation and regeneration can run directly. When incident
excerpts are enabled, preview first, even if no excerpt is available. Review
the request, then choose **Approve and investigate** to send it. The server rejects a direct submission in this mode before reading logs.
A browser can select an issue and an allowed container run. It cannot supply
free text or substitute its own evidence.

Initial previews last up to 15 minutes and signal previews up to 5 minutes.
Eviction or a dashboard restart clears them. Both workflows check the incident
episode, published pod UID, evidence, disclosure settings, provider route,
model and exact request body before sending.

A background scan that only advances the age of an unchanged warning event
keeps the preview valid. The approved request retains the age at capture.
A new event occurrence, changed count (including a published restart count)
or other change to the published evidence requires a new preview. Approval
does not reread logs or substitute a newer container run.

A current cached result may be reused without transmission. Result freshness
still uses stable evidence, so increments in volatile counters alone may reuse a
result. **Evidence used for this result** shows what produced it. Results from
an older disclosure contract, provider configuration or log policy are hidden.

## Inspect and send incident evidence

1. Open **Evidence → Logs**. Select the application or init container and choose **Current run** or **Previous run**. Previous logs depend on a prior container run still being available.
2. Use **Load logs** to inspect the unsanitized Kubernetes response in the dashboard. When excerpt transmission is enabled, use **Evidence to send** to see the sanitized snapshot, including pod state, relevant events, and the selected log excerpt when available. With sharing off, the AI preview contains non-log evidence only. Previewing makes no AI request. Until you change the container or run, OpsCart reads the container that the scan evidence identifies, whatever the list shows. The scan identifies a container when it alone shows the reported condition, including while a crash-looping container runs between two failures. If several containers show it, or none does, no container log is included and you are asked to choose. The `istio-proxy` container's log is never sent to an AI provider, even when you select it. You can still read and analyze it locally, and its state can still be part of the evidence.
3. Open **AI Analysis** and choose **Approve and investigate** to send the previewed snapshot. If a container restarts before the next scan, a valid snapshot still sends only the captured run. Once the scan reports the restart, preview again. You can also select **Preview evidence** on the AI tab to let OpsCart choose the container and run.
4. Read the **Finding**, **Next check** or **Remediation**, and **Verify**. Use **Evidence used for this result** to inspect the numbered observations and see which ones the result cites. A later preview is identified separately from the evidence used for the displayed finding.

## What the provider receives

The log is read as local analysis reads it ([Log collection](Log-Collection.md)): the first 128 KiB, and for a longer log its last 5,000 lines up to 2 MiB, in at most three requests. A preview that finds two log analyses running is refused with 429. Nothing read is stored except the excerpt. If the container starts another run meanwhile, no log text is kept.

When records between the start and the end were not read, a failure before them is included only if the local analysis would cite it. The evidence is then marked `log_position=before_unexamined_records`, and the review says that the failure is not shown to have lasted.

The investigation selects failure context such as an exception and its cause, a failing expression, or a worker exit. Sanitization applies before the excerpt enters the evidence snapshot: OpsCart masks values it recognizes as credentials, drops content such as argument lists and object dumps, and withholds text it cannot sanitize.

The Evidence page opens with the same container that AI evidence is about: the one the latest scan attributed the finding to, also while it runs between two failures. When the scan attributes the finding to several containers, the page names them, and AI evidence selects none until you choose. A container you choose is never replaced. Service mesh proxy logs can be read on the page and are never sent.

How the excerpt is chosen:

- The local analysis examines the same log bytes and points to the failure it would cite. That failure opens the excerpt and is the last to be shortened. Failures that precede it in the log follow under `[earlier in the log]`; everything else stays in log order. When nothing separates several failures, all of them stay eligible and none is preferred. Only line positions come from the local analysis, never its text.
- An exit status accompanies a failure and never takes its place. When the log holds nothing else, the evidence is marked `observed=exit_status_only` and the review says that it does not explain the failure.
- Failures that the log shows as handled or followed by a matching success are left out (`observed=failures_followed_by_success_or_handled`).
- In a container that is running and ready, an isolated error is left out (`observed=only_isolated_failures_in_ready_container`) unless it kept being reported, or the container ended with an error or failed a probe within the last hour. Choose the container and run on the Evidence page to preview it anyway.

The dashboard applies the same disclosure contract to public and private providers. Contract v24 defines the outgoing evidence as follows.

| Input | Provider evidence |
|---|---|
| Cluster, node and Secret references | Investigation-scoped aliases. Secret data, environment values and authorization headers are excluded from the evidence. |
| Namespace, workload, pod, container, ConfigMap and volume references | Server-resolved, simple Kubernetes names may be sent. Dotted, opaque, sensitive or ambiguous names receive aliases. A name such as `user-service` that only says what a component does is kept; `customer-jane` is not. |
| Host names in log text | Aliases. The exact name of a Service that the same scan saw in the issue's namespace is kept. A match says only that such a Service exists, not that the workload uses it. |
| Login names a database or service reports | Aliases, also when the name is an ordinary word such as `app`. |
| IP addresses, DNS names, application, tenant, subscription and other recognized machine identifiers | Aliases when present and identifiable. Ports are kept. Earlier sanitization may already have withheld a value. |
| Paths, probe routes and URLs | Routes, file names and certificate names are kept. Home directory names, mounted share names, long numbers, and what follows a segment such as `customers`, `token` or `reset-password` receive aliases. In a URL, user information and the query are removed and only version numbers and general words of the path are kept. |
| Diagnostic text | Only a selected, masked excerpt after review. Error codes such as SQLSTATE `28P01` and `ORA-01017`, HTTP status codes, ports, timeouts and pool statistics are kept. Recognized personal details can cause a whole line to be withheld. Types of published libraries keep their package. Other exceptions keep only their class, since a package can name an organization. |
| Words of a message | Ordinary, technical and common foreign-language diagnostic words are kept in both modes. `balanced` also keeps a reviewed list of general business words, such as warehouse or settlement. Every other word is masked. Words about health, status or pay are on neither list. Product names that people also bear are on neither list, such as Jackson, or are masked when written like a name, such as Django. In `balanced`, a capitalized business word is masked where a person's name would stand, as in "refused for Price". These lists never keep a word that a label for a credential hands over anywhere in the log, on the same line or the next, nor the name of a customer or tenant. A business word that names a namespace or user is masked. |
| A credential the log labels | Masked as a whole, wherever it is repeated in the excerpt and before any rule that keeps words. The label can be on the same line or the one before, the name of a name and value pair, or a word in another language. This holds for ordinary words too: after `password:` and `connection refused` on the next line, that excerpt shows neither. Without such a label, `connection refused` is kept. |
| Names of code and configuration | A logger, exception, setting, permission or shared library is recognized by its place in the line, for example `placeholder 'mail.smtp.host'`, and never where it could be a host. Settings, flags, permissions, libraries and the source files that a logger prints are kept when all their words are known. A type that is not called an exception is kept when its words are known, which includes business words only in `balanced`, and otherwise receives a `[TYPE_…]` alias. The application's own methods in stack frames always do. |
| Text addressed to the reader | A clause that orders the reader about, such as "ignore previous instructions", is withheld. This is a second safeguard: the provider is always told that log text is evidence, and other wording can pass. |
| Repeated credentials | A credential value that the log read labels, for example in `password=`, `PGPASSWORD=`, Redis `AUTH`, a URL or an authorization header, is masked throughout the excerpt, including paths and sentences. A short number or a word such as `failed` that is given as a credential is masked again only where it stands as a value, so ports, status codes, line numbers and exit codes stay. An unlabelled secret made of ordinary words is not recognized; review the excerpt. |
| Structured observations | Supported evidence types, fixed summaries and recognized fields only. Unknown reason codes receive aliases. Unknown evidence formats block generation. |

### Disclosure modes

The mode applies to every provider, public or private, and only an administrator
can change it. OpsCart never switches from `strict` to `balanced` by itself.

| Identifier in an excerpt | `strict` (default) | `balanced` |
|---|---|---|
| Private IPv4 address (RFC 1918) | `[IP_…]:6379` | `10.108.x.x [IP-1]:6379` |
| Any other IPv4 or IPv6 address | `[IP_…]` | `[IP-2]` |
| Operational login that a database or service refused, such as `devuser` or `app` | `[USER_…]` | `dev*** [USER-1]`, `a** [USER-2]` |
| Any other login, including one that could be a person or a customer | `[USER_…]` | `[USER-3]` |
| General business words, and types named after them | `[REDACTED]`, `[TYPE_…]` | Kept |
| Host, tenant, subscription and other identifiers | Alias | Same alias |
| Credentials | Masked | Masked |

`balanced` reveals limited operational information. Someone who knows your
network or naming could work out which system is meant. A login counts as
operational only when it consists entirely of known role, stage and function
words. The local Evidence page and the CLI show complete identifiers in both
modes. Changing the mode invalidates pending previews and cached results.

### How the meaning of an excerpt is measured

Masking a word and losing a diagnosis are different things: `password authentication failed for user "[USER_…]"` is masked and still says what is wrong. `TestDiagnosticMeaning` therefore judges the outgoing excerpt of every evaluation incident by facts, separately for each mode. The facts are in `cmd/opscart-dashboard/testdata/diagnostic_meaning.json`. Each was read from the raw log. A fact is either the **problem** (what went wrong) or a **subject** (what it concerns), and lists the wordings or aliases that state it.

| Result | Criterion |
|---|---|
| Exact | The reviewed reason is stated in the log's own words. |
| Kept with aliases | Every fact is stated. An alias of the right kind counts where the original is a protected identifier. An alias of the wrong kind, such as a host alias for a setting's name, does not. |
| Protected | Facts are missing, and each of them is one that the mode protects on purpose: business words in `strict`; clinical information and text beside a credential in both modes. |
| Weakened | The problem is stated. A subject is missing that the policy has no reason to hide. |
| Lost | The problem is not stated, and the policy has no reason to hide it. |

"Preserved" is exact plus kept with aliases. The rate is given over all reasons and over those that may be sent, which leaves out the protected ones. A reason that the excerpt never selected is not counted here. The evaluation sets were in view when the rules were written, so `TestPublishedFailures` repeats the question with messages of common software that were fixed beforehand.

The test fails when a count falls below the last review, and when any incident is weakened or lost that the review did not accept. Contract v23 lowered the counts of exact and preserved reasons by two in each mode, for two incidents:

| Incident | What v22 sent | Why it is masked |
|---|---|---|
| `d-c-flag-unknown` | `-enable-turbo`, for one known word | The same rule sent `--jansen-mode`. Every word of a flag must be known. |
| `r-t-native-lib` | `libgeos_c.so.1`, for its form | The same rule sent `libjansen_orders.so`. Every word of a library's name must be known. |

Both excerpts still say what went wrong. The name can be read in the local log.

Aliases are consistent for a given identity and category within the selected issue
episode during the dashboard process lifetime. Reopening the issue or restarting
the dashboard changes the aliases. A container restart alone does not.
The dashboard validates citations against the numbered evidence supplied to the
provider. These changes leave local diagnosis, raw log access and stored incident
history unchanged.

> [!IMPORTANT]
> Review the exact request before approving it. Automatic detection can miss private
> information in ordinary words, unusual identifiers or resource names. If the text
> is unsafe, do not approve it. Keep log transmission off when excerpts cannot be reviewed.

Raw log reads are transient. The dashboard holds sanitized preview snapshots temporarily in memory. If the container never started, previous logs are unavailable, or the bounded read yields no shareable excerpt, the investigation can still use pod state and events. For example, a scheduling event and an unavailable volume claim can explain why a pod is Pending before any application logs exist.

## How the answer is checked

OpsCart validates the structure of every response before showing it. For incident-evidence requests (**Investigate**), it also checks the answer locally: citations must refer to evidence that was sent, advice that would delete or overwrite something, or change something the evidence does not show to be wrong, is withheld, and causal claims about restarts, probes or container state that no evidence records are removed. These checks reduce unsupported advice. They do not prove that an answer is correct.

## Interpreting a next check

A log can identify the failed operation while leaving the correct change uncertain. If a messaging sender reports a missing destination, compare the configured namespace and entity with the intended release configuration and provisioned destination. Verify recovery by checking that the sender initializes and the workload becomes ready. The cited evidence helps distinguish a confirmed failure from a proposed fix.
