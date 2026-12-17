# AI investigation

Use AI Analysis from the War Room or an incident’s investigation page to diagnose a workload. OpsCart combines Kubernetes observations with selected application diagnostics. The operator decides whether to act on the result. OpsCart does not change the workload.

## Enable incident evidence

AI is disabled by default. Enable AI and configure the provider and model. For incident-specific evidence, also enable `ai.incidentEvidence` in Helm or set `OPSCART_AI_INCIDENT_EVIDENCE=true` for a local dashboard. Container log access must be enabled to include excerpts. See the [Helm setup and configuration values](../helm/opscart-watcher/README.md#ai-analysis).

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

1. Open **Evidence → Container Logs**. Select the application or init container and choose **Current** or **Previous**. Previous logs depend on a prior container run still being available.
2. Use **Load logs** to inspect the raw Kubernetes response locally. Use **Evidence to send** to see the sanitized snapshot, including pod state, relevant events, and the selected log excerpt when available. Previewing makes no AI request.
3. Open **AI Analysis** and choose **Investigate** to send the previewed snapshot. OpsCart reuses that snapshot even if the container restarts. If the snapshot expires, capture another preview. You can also start an investigation directly and let OpsCart select the container and run.
4. Read the **Finding**, **Next check** or **Remediation**, and **Verify**. Expand **View evidence used** to inspect the numbered observations cited in the result. A later preview is identified separately from the evidence used for the displayed finding.

## What the provider receives

The log read is bounded to the last 200 lines and 256 KiB. The investigation selects failure context such as an exception and its cause, a failing expression, or a worker exit. Credential redaction applies before the excerpt enters the evidence snapshot. Diagnostic endpoints, resource identifiers, and personal information in application messages can remain visible. Review the preview against the disclosure policy for the configured provider.

Raw log reads are transient. The dashboard holds sanitized preview snapshots temporarily in memory. If the container never started, previous logs are unavailable, or the bounded read yields no shareable excerpt, the investigation can still use pod state and events. For example, a scheduling event and an unavailable volume claim can explain why a pod is Pending before any application logs exist.

## Interpreting a next check

A log can identify the failed operation while leaving the correct change uncertain. If a messaging sender reports a missing destination, compare the configured namespace and entity with the intended release configuration and provisioned destination. Verify recovery by checking that the sender initializes and the workload becomes ready. The cited evidence helps distinguish a confirmed failure from a proposed fix.
