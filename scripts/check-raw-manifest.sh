#!/usr/bin/env bash
# Run from the repository root. No cluster or credentials required.
# Keeps deploy/dashboard.yaml aligned with the Helm chart's container hardening
# and log configuration: log viewing is on and backed by exactly one read-only
# pods/log rule.
set -euo pipefail

manifest=deploy/dashboard.yaml
fail() { echo "$1" >&2; exit 1; }

dashboard=$(awk '
  /^        - name: dashboard$/ { found=1; next }
  /^        - |^      [^ ]|^---/ { found=0 }
  found { print }
' "$manifest")
[[ "$dashboard" == *'          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]'* ]] || fail "Missing dashboard container security settings in $manifest"

[[ "$dashboard" == *'            - name: OPSCART_LOGS_ENABLED
              value: "true"'* ]] || fail "$manifest must set OPSCART_LOGS_ENABLED=true"
if grep -Eq '^ *- name: OPSCART_AI_LOG_TRANSMISSION' <<<"$dashboard"; then
  fail "$manifest must not set OPSCART_AI_LOG_TRANSMISSION (AI log transmission is off by default)"
fi

# The pods/log rule must be exactly one read-only get rule.
active=$(grep -v '^ *#' "$manifest")
[[ $(grep -c 'pods/log' <<<"$active") -eq 1 ]] || fail "$manifest must contain exactly one pods/log rule"
[[ "$active" == *'  - apiGroups: [""]
    resources: ["pods/log"]
    verbs: ["get"]'* ]] || fail "$manifest pods/log rule must be exactly: apiGroups [\"\"], resources [\"pods/log\"], verbs [\"get\"]"
grep -Eq 'pods/(exec|attach)|"(create|update|patch|delete|deletecollection|\*)"' <<<"$active" \
  && fail "$manifest grants a write, exec or attach permission"
echo 'Raw manifest checks passed'
