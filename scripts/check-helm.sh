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
# With AI disabled the chart renders exactly one AI variable: log transmission
# pinned to "off". Anything else (enablement, credentials, provider settings)
# must stay absent.
expect_ai_disabled() {
  local names
  names=$(grep -o 'name: OPSCART_AI_[A-Z_]*' <<<"$manifest" || true)
  [[ "$names" == 'name: OPSCART_AI_LOG_TRANSMISSION' ]] || { echo "Unexpected OPSCART_AI_ variables: ${names:-none}" >&2; exit 1; }
  grep -A1 -F 'name: OPSCART_AI_LOG_TRANSMISSION' <<<"$manifest" | grep -Fq 'value: "off"' || { echo "OPSCART_AI_LOG_TRANSMISSION is not \"off\"" >&2; exit 1; }
  absent OPSCART_AI_ENABLED
  absent OPSCART_AI_API_KEY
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
expect_ai_disabled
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
cluster_config=(--set clustersConfig.existingConfigMap=cluster-files)
cluster_identity=("${cluster_config[@]}" --set clustersConfig.workloadIdentity=true)
manifest=$(render "${cluster_config[@]}" --set kubeconfig.existingSecret=remote-access)
expect '--clusters-config=/etc/opscart/clusters/clusters.yaml'
expect 'mountPath: /etc/opscart/clusters'
expect 'name: "cluster-files"'
expect 'secretName: "remote-access"'
absent 'azure.workload.identity/use'
manifest=$(render "${cluster_identity[@]}" --set serviceAccount.create=false,serviceAccount.name=reader)
expect 'azure.workload.identity/use: "true"'
expect 'serviceAccountName: reader'
expect_ai_disabled
absent 'name: KUBECONFIG'
manifest=$(render "${cluster_identity[@]}" --set-string 'serviceAccount.annotations.azure\.workload\.identity/client-id=example-client')
expect 'azure.workload.identity/use: "true"'
expect 'azure.workload.identity/client-id: example-client'
reject 'requires clustersConfig.existingConfigMap' --set clustersConfig.workloadIdentity=true
reject 'serviceAccount.annotations' "${cluster_identity[@]}"
for arg in '--cluster=example' '--clusters' '-c' '--clusters-config=other'; do
  reject 'conflicts with cluster selection' "${cluster_config[@]}" --set-string "args[0]=$arg"
done
manifest=$(render --set kubeconfig.existingSecret=remote-access --set-string 'args[0]=--cluster=example')
expect '--cluster=example'
expect 'name: KUBECONFIG'
absent '--clusters-config'
absent 'name: clusters-config'
echo 'Helm checks passed'
