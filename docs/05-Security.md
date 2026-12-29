# Security

## Read-only by design

OpsCart's Kubernetes RBAC is `get`/`list`/`watch` only — no create, update,
patch, or delete verbs on any resource, including `endpointslices` (added in v1.7.1).
The Investigation log preview adds only `get` on the `pods/log` subresource.
It is enabled by default in both Helm and the raw manifest, cluster-wide, and
can be disabled with Helm `logs.enabled=false` or, in the raw manifest,
`OPSCART_LOGS_ENABLED=false` plus removing the `pods/log` rule. It does not add
a mutation verb. The log viewer, local log analysis and permitted AI evidence
all use it. Sending logs to an AI provider remains off by default.
There is no code path in the binary that issues a write call to the
Kubernetes API. This is enforced at the RBAC layer, not just by convention:
even if the binary were compromised, the ServiceAccount it runs under cannot
mutate cluster state.

## Container posture

- `FROM scratch` — no shell, no package manager, no attack surface beyond the
  Go binary itself
- Runs as non-root, UID 65534
- Statically compiled (`CGO_ENABLED=0`), no dynamic linking
- CI scans each image build with Trivy and fails on fixable HIGH or CRITICAL
  vulnerabilities; run your own scan against the release you deploy
- Kubernetes scanning makes no outbound calls. The dashboard makes no pricing
  requests by default (`pricing.source=none`); only `none` guarantees that.
  Opting in with `auto` or
  `embedded` both query the public Azure Retail Prices API for Azure nodes
  (no credentials); `aws-api` calls the AWS Pricing API. The `opscart-scan`
  CLI has its own `--pricing-source` and is unchanged. There is no telemetry,
  phone-home, or license server.

## What's stored

The SQLite database (`opscart.db`) holds operational metadata: resource
names, namespaces, restart counts, event timestamps, severity levels. It
does not store Secret *values*, environment variable contents, log
bodies, or the failure reasons that local log analysis extracts. Treat the
database file with the same sensitivity as `kubectl get` output — it reveals cluster topology and workload names, not application
data.

When log access is enabled, the log viewer fetches a maximum of 200 lines and 256
KiB per read from Kubernetes, and only after a user requests it. The response is marked
`no-store`; log bodies are not written to SQLite or application logs. They
are cleared from the page when the user navigates away. Application logs can
contain secrets, tokens, or personal data, so dashboard access should be
granted accordingly.

**Analyze logs locally** interprets one container run's log inside the dashboard.
It makes at most three requests on demand, about 2.4 MiB in total: the start of
the log and, for a longer log, its recent tail. The content is held in memory
only while it is analyzed. It contacts no AI provider, ignores the AI settings and returns the sanitized
diagnosis, not the log. The log viewer shows the log unsanitized.

## What can leave the cluster

AI Analysis is off by default. When it is enabled, a request goes to the
configured provider only when an operator asks for one. The log transmission
and incident evidence settings limit what it can carry. Public and private
providers share the same server-side disclosure rules. Safe Kubernetes names
can leave the cluster. Cluster identities and Secret references receive aliases. Addresses and logins
in log excerpts receive aliases too, unless an administrator sets
[`OPSCART_AI_DISCLOSURE_MODE=balanced`](AI-Investigation.md#disclosure-modes),
which shows part of private IPv4 addresses and operational logins.
Incident investigations with excerpt sharing enabled and all signal refinements
require review and approval of a specific request. Sanitization is best
effort and does not guarantee complete credential removal, so operators must
review outgoing evidence. See
[AI investigation](AI-Investigation.md#how-the-settings-combine).

## Authentication

OpsCart ships with a safety-net authentication layer on by default — the
dashboard is never silently open, even if you skip configuration entirely.

### Helm-managed credentials

When `auth.existingSecret` is empty, the Helm chart creates a
release-managed Secret. Helm uses the existing Secret data during upgrades,
so the generated username and password remain stable across pod restarts and
chart upgrades.

```bash
kubectl get secret -n opscart-system opscart-watcher-auth \
  -o jsonpath='{.data.username}' | base64 --decode
echo
kubectl get secret -n opscart-system opscart-watcher-auth \
  -o jsonpath='{.data.password}' | base64 --decode
echo
```

You can instead manage the Secret yourself. It must contain non-empty
`username` and `password` keys:

```yaml
auth:
  existingSecret: "opscart-auth"
```

`auth.existingSecret` remains supported for existing installations and for
credentials managed by an external secret controller.

### Standalone execution

Outside Helm, OpsCart accepts `OPSCART_AUTH_USER` and `OPSCART_AUTH_PASS`, or
`OPSCART_AUTH_SECRET_NAME` with mounted `username` and `password` files. If no
credentials are configured, it generates and logs a random password at
startup. That standalone password is process-local and changes after every
restart.

### Recommended pattern: authenticate at the ingress

Put OpsCart behind the same reverse-proxy authentication pattern you
already use for other internal tools. **oauth2-proxy** is the most common
choice — it supports GitHub, Google, Azure AD, Okta, and generic OIDC as
backends, and integrates directly with an NGINX or any ingress controller
that supports `auth-url`/`auth-signin` annotations.

The pattern:

```
Browser → Ingress (auth-url annotation) → oauth2-proxy → OpsCart :8080
                                              ↓
                                     Your IdP (Azure AD / Google / GitHub)
```

Unauthenticated requests are redirected to your identity provider; OpsCart
itself never sees a request that hasn't already been authenticated at the
ingress layer. OpsCart's own listener can remain plain HTTP because the
ingress terminates TLS and enforces auth before traffic ever reaches the
pod.

See `helm/opscart-watcher/values-oauth2-proxy-example.yaml` for a working
example.

**Do not** expose the OpsCart Service via a public LoadBalancer or
an unauthenticated Ingress. Basic authentication protects the dashboard, but
TLS and an identity-aware ingress remain the recommended posture for shared
or internet-reachable deployments.

## Reporting a vulnerability

Please report suspected security vulnerabilities privately
through [GitHub Security Advisories](https://github.com/opscart/opscart-k8s-watcher/security/advisories/new).

Include the affected version, reproduction steps and
potential impact. Do not include production credentials,
tokens or sensitive application logs.

Please avoid opening public issues for unpatched
security vulnerabilities.
