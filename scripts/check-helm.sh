#!/usr/bin/env bash
# Run from the repository root. No cluster or credentials required.
set -euo pipefail

render() {
  helm template check helm/opscart-watcher --set auth.existingSecret=login "$@"
}
expect() {
  grep -Fq -- "$1" <<<"$manifest" || { echo "Missing $1" >&2; exit 1; }
}
absent() {
  if grep -Fq -- "$1" <<<"$manifest"; then echo "Unexpected $1" >&2; exit 1; fi
}
expect_dashboard_security() {
  local dashboard
  dashboard=$(awk '
    /^        - name: dashboard$/ { found=1; next }
    /^        - |^      [^ ]|^---/ { found=0 }
    found { print }
  ' <<<"$1")
  [[ "$dashboard" == *'          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]'* ]] || { echo "Missing dashboard security settings" >&2; exit 1; }
}
reject() {
  local reason=$1
  shift
  if manifest=$(render "$@" 2>&1); then echo "Expected failure: $reason" >&2; exit 1; fi
  expect "$reason"
}

manifest=$(render)
expect_dashboard_security "$manifest"
expect "kind: ClusterRoleBinding"
expect "kind: ClusterRole"
absent OPSCART_AI_
absent 'tolerations:'
absent 'azure.workload.identity/use'

ai=(--set ai.enabled=true,ai.model=sample)
foundry=("${ai[@]}" --set ai.provider=azure-foundry,ai.baseURL=https://example.openai.azure.com/openai/v1)
for provider in openai azure-foundry; do
  manifest=$(render "${ai[@]}" --set "ai.provider=$provider,ai.existingSecret=provider-key,ai.apiKeyKey=credential")
  expect OPSCART_AI_API_KEY
  expect 'name: "provider-key"'
  expect 'key: "credential"'
  expect 'value: "api-key"'
done

identity=("${foundry[@]}" --set ai.authMode=workload-identity)
manifest=$(render "${identity[@]}" -f - <<'YAML'
rbac:
  create: false
serviceAccount:
  annotations:
    azure.workload.identity/client-id: "example-client"
podLabels:
  component: dashboard
  app.kubernetes.io/instance: conflicting
podAnnotations:
  example.org/owner: platform
nodeSelector:
  pool: shared
tolerations:
  - key: dedicated
    operator: Equal
    value: shared
    effect: NoSchedule
kubeconfig:
  existingSecret: remote-access
YAML
)
expect_dashboard_security "$manifest"
absent 'kind: ClusterRole'
absent OPSCART_AI_API_KEY
absent conflicting
expect 'kind: ServiceAccount'
expect 'azure.workload.identity/client-id:'
expect 'azure.workload.identity/use: "true"'
expect 'value: "workload-identity"'
expect 'component: dashboard'
expect 'example.org/owner: platform'
expect 'pool: shared'
expect 'effect: NoSchedule'
expect 'secretName: "remote-access"'

manifest=$(render "${identity[@]}" --set serviceAccount.create=false,azureBilling.workloadIdentity.enabled=true)
absent 'opscart-watcher/templates/serviceaccount.yaml'
expect 'azure.workload.identity/use: "true"'
manifest=$(render --set azureBilling.workloadIdentity.enabled=true)
expect 'azure.workload.identity/use: "true"'
reject 'ai.existingSecret' "${ai[@]}"
reject 'ai.authMode' "${ai[@]}" --set ai.authMode=invalid
reject 'ai.provider' "${ai[@]}" --set ai.provider=unknown
reject 'requires ai.provider=azure-foundry' "${ai[@]}" --set ai.authMode=workload-identity
reject 'azure.workload.identity/client-id' "${identity[@]}"
echo 'Helm checks passed'
