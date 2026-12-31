# Deployment instructions

Applies to `helm/` and `deploy/`. Adds to the [root AGENTS.md](../AGENTS.md).

## Least privilege

- RBAC stays `get`/`list`/`watch`, plus `get` on `pods/log` while logs are
  enabled. No mutating verbs.
- A new resource or verb changes the chart, `deploy/dashboard.yaml` and
  [docs/05-Security.md](../docs/05-Security.md) together.
- Keep the dashboard container non-root with privilege escalation off and
  capabilities dropped. The optional `volume-permissions` init container is the
  one root exception; do not add others.

## Defaults and compatibility

- Keep upgrades working with existing values: do not remove or repurpose a value
  silently, and do not infer a new permission from an old setting.
- AI stays disabled and log transmission `off` by default. With AI disabled, the
  chart renders no other AI variable.
- External pricing requests stay opt-in.
- The workload identity pod label is shared by AI, cluster access and billing.
  Changing one must not remove it from the others.

## Secrets and authentication

- Reference Secrets; do not put credentials in values, ConfigMaps or manifests.
- Never read or commit local values files that hold credentials.
- The dashboard is never unauthenticated by default, and upgrades keep generated
  credentials stable.

## Validation

`helm lint helm/opscart-watcher`, `scripts/check-helm.sh` and
`scripts/check-raw-manifest.sh`. Release versions must agree across the chart and
manifests (`scripts/check-release-version.sh`). One dashboard test renders the
chart: when changing pricing or billing values, also run
`go test ./cmd/opscart-dashboard -run HelmRendersPricing`.
