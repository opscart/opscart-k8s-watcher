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

## Settings

| Environment variable | Helm value | Default | Effect |
|---|---|---|---|
| `OPSCART_LOGS_ENABLED` | `logs.enabled` | `true` | Whether the dashboard may read container logs for the log viewer, local analysis or AI evidence. An invalid value disables log reads. |
| `OPSCART_AI_ENABLED` | `ai.enabled` | `false` | Whether AI Analysis is available. While it is off, the two settings below have no effect. |
| `OPSCART_AI_LOG_TRANSMISSION` | `logs.transmission` | `off` | The most log-derived data a request may carry: `off`, `signals` or `excerpts`. |
| `OPSCART_AI_INCIDENT_EVIDENCE` | `ai.incidentEvidence` | `false` | Whether a request may include live pod state, configuration, events and volume claim lookups. Required for excerpts. |

The defaults are the same for a standalone dashboard, the Helm chart and `deploy/dashboard.yaml`. With AI enabled, an invalid value for either AI setting stops startup. Restart the dashboard after a change.

### How the settings combine

With `OPSCART_LOGS_ENABLED=true`:

| Log transmission | Incident evidence `false` | Incident evidence `true` |
|---|---|---|
| `off` | **Generate** sends the published scan and incident history. No log-derived data. | **Investigate** adds live incident evidence. No log-derived data. |
| `signals` | As `off`. After an analysis, **Investigate deeper** can send log signals. | As `off`. Signals are not sent and **Investigate deeper** is hidden. |
| `excerpts` | As `signals`. No excerpt is sent. | **Investigate** can add one sanitized excerpt from one container run. **Investigate deeper** is hidden. |

With `OPSCART_LOGS_ENABLED=false`, no combination reads or sends logs.

**Signals** are fixed categories, such as a connection refusal or an uncaught exception, with counts and inspection metadata. They contain no log lines. **Investigate deeper** reads the logs and shows the detected signals first, without a provider call. **Refine analysis** then sends them with the existing evidence. An unclassified error marker alone is not enough to refine.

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
origin, model, workload identifiers and incident details. Expand **Full request
body including instructions** to see the JSON that would be sent. The provider
URL path and authorization headers stay private. Preview makes no provider call.
With incident evidence disabled, preview uses the published scan and incident
history without fetching live logs.

The preview is optional. Generate or Investigate can still run directly.
When you submit a preview, an expired snapshot, changed incident episode, changed
published pod UID or changed provider request requires another preview. A cached
result may be reused without transmission. This preview covers initial analysis
and regeneration. The separate log-signal refinement flow has its own controls.

## Inspect and send incident evidence

1. Open **Evidence → Container logs**. Select the application or init container and choose **Current run** or **Previous run**. Previous logs depend on a prior container run still being available.
2. Use **Load logs** to inspect the unsanitized Kubernetes response in the dashboard. When excerpt transmission is enabled, use **Evidence to send** to see the sanitized snapshot, including pod state, relevant events, and the selected log excerpt when available. With sharing off, the AI preview contains non-log evidence only. Previewing makes no AI request.
3. Open **AI Analysis** and choose **Investigate** to send the previewed snapshot. OpsCart reuses that snapshot even if the container restarts. If the snapshot expires, capture another preview. You can also start an investigation directly and let OpsCart select the container and run.
4. Read the **Finding**, **Next check** or **Remediation**, and **Verify**. Use **Evidence used for this result** to inspect the numbered observations and see which ones the result cites. A later preview is identified separately from the evidence used for the displayed finding.

## What the provider receives

The log read is bounded to the last 200 lines and 256 KiB. The investigation selects failure context such as an exception and its cause, a failing expression, or a worker exit. Sanitization applies before the excerpt enters the evidence snapshot: OpsCart masks values it recognizes as credentials, drops content such as argument lists and object dumps, and withholds text it cannot sanitize.

> [!IMPORTANT]
> Sanitization is best effort and does not guarantee complete credential removal. A secret made of ordinary words, or in a form OpsCart does not recognize, can remain. Hostnames, resource identifiers and personal information can also remain visible. An operator must still review the outgoing evidence against the disclosure policy for the configured provider.

Every request identifies the cluster, namespace, workload and finding, even when it carries no log-derived data. Incident evidence can also name the ConfigMaps, Secrets and volume claims the container refers to. It does not include their contents or environment variable values.

Raw log reads are transient. The dashboard holds sanitized preview snapshots temporarily in memory. If the container never started, previous logs are unavailable, or the bounded read yields no shareable excerpt, the investigation can still use pod state and events. For example, a scheduling event and an unavailable volume claim can explain why a pod is Pending before any application logs exist.

## How the answer is checked

OpsCart validates the structure of every response before showing it. For incident-evidence requests (**Investigate**), it also checks the answer locally: citations must refer to evidence that was sent, advice that would delete or overwrite something, or change something the evidence does not show to be wrong, is withheld, and causal claims about restarts, probes or container state that no evidence records are removed. These checks reduce unsupported advice. They do not prove that an answer is correct.

## Interpreting a next check

A log can identify the failed operation while leaving the correct change uncertain. If a messaging sender reports a missing destination, compare the configured namespace and entity with the intended release configuration and provisioned destination. Verify recovery by checking that the sender initializes and the workload becomes ready. The cited evidence helps distinguish a confirmed failure from a proposed fix.
