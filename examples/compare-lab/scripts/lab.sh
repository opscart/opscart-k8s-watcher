#!/usr/bin/env bash
# The OpsCart Compare laboratory: three local Kind clusters with synthetic
# workloads. See ../README.md.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

BUSYBOX_IMAGE=busybox:1.37.0
DIGEST_IMAGE=opscart-compare-lab/digest-demo:1.0.0

usage() {
  cat <<'USAGE'
usage: lab.sh <command> [--profile smoke|regional|full]

  preflight   check tools, Docker resources and existing Kind clusters
  create      create the profile's Kind clusters
  deploy      create namespaces and apply the profile's manifests
  verify      wait for runtime states, count objects, run the comparisons
  status      show the laboratory clusters that exist
  destroy     delete them; requires --confirm opscart-compare-lab

The default profile is smoke.
USAGE
}

# targets prints "cluster namespace directory" for every namespace of the
# profile. A directory of "-" means the namespace stays empty.
targets() {
  echo "opscart-nonprod dev-orders overlays/dev-orders"
  echo "opscart-nonprod qe-orders overlays/qe-orders"
  [[ "$PROFILE" == smoke ]] && return 0
  echo "opscart-prod-east orders overlays/east-orders"
  echo "opscart-prod-central orders overlays/central-orders"
  [[ "$PROFILE" == regional ]] && return 0
  cat <<'FULL'
opscart-nonprod e2e-orders overlays/e2e-orders
opscart-nonprod payments scenarios/payments/nonprod
opscart-nonprod lab-matching scenarios/lab-matching
opscart-nonprod lab-empty -
opscart-prod-east payments scenarios/payments/prod-east
opscart-prod-east lab-runtime scenarios/lab-runtime/prod-east
opscart-prod-central payments scenarios/payments/prod-central
opscart-prod-central lab-runtime scenarios/lab-runtime/prod-central
FULL
}

profile_clusters() { targets | awk '!seen[$1]++ {print $1}'; }

preflight() {
  local tool
  for tool in docker kind kubectl go; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
  done
  echo "host: $(uname -sm)"
  docker info --format 'docker: {{.ServerVersion}}, {{.NCPU}} CPUs, {{.MemTotal}} bytes of memory, {{.Architecture}}' ||
    die "the Docker daemon is not reachable"
  kind version
  kubectl version --client 2>/dev/null | head -1
  go version
  echo "free disk: $(df -h "$HOME" | awk 'NR==2 {print $4}')"
  echo "laboratory state: $STATE_DIR"
  local c
  for c in "${LAB_CLUSTERS[@]}"; do
    if ! cluster_exists "$c"; then
      echo "$c: does not exist"
    elif [[ -f "$STATE_DIR/owner/$c" && "$(node_id "$c")" == "$(cat "$STATE_DIR/owner/$c")" ]]; then
      echo "$c: exists, created by this laboratory"
    else
      echo "$c: EXISTS BUT IS NOT OWNED by this laboratory; create and deploy will refuse it"
    fi
  done
}

# new_cluster creates one cluster into its own kubeconfig, so that clusters
# can be created at the same time without sharing a file.
new_cluster() {
  local c="$1" started=$SECONDS
  kind create cluster --name "$c" --config "$LAB_DIR/clusters/$c.yaml" \
    --kubeconfig "$STATE_DIR/kubeconfig.$c" --wait 180s >"$STATE_DIR/create-$c.log" 2>&1 || {
    cat "$STATE_DIR/create-$c.log" >&2
    return 1
  }
  node_id "$c" >"$STATE_DIR/owner/$c"
  rm -f "$STATE_DIR/kubeconfig.$c" "$STATE_DIR/create-$c.log"
  note "$c created in $((SECONDS - started))s"
}

create() {
  local c pid pids=() failed=0
  for c in $(profile_clusters); do
    if cluster_exists "$c"; then
      [[ -f "$STATE_DIR/owner/$c" ]] || die "$c exists, but this laboratory did not create it; refusing to touch it"
      note "$c exists"
    else
      note "creating $c"
      new_cluster "$c" &
      pids+=($!)
    fi
  done
  for pid in ${pids[@]+"${pids[@]}"}; do wait "$pid" || failed=1; done
  [[ $failed == 0 ]] || die "cluster creation failed"
  for c in $(profile_clusters); do
    # Written here, one at a time.
    [[ "$(node_id "$c")" == "$(cat "$STATE_DIR/owner/$c")" ]] || die "$c is not the cluster this laboratory created"
    kind export kubeconfig --name "$c" --kubeconfig "$LAB_KUBECONFIG" >/dev/null 2>&1 ||
      die "cannot export the kubeconfig of $c"
    verify_endpoint "$c"
    if [[ -z "$(kc "$c" -n kube-system get configmap "$MARKER" --ignore-not-found -o name)" ]]; then
      kc "$c" -n kube-system create configmap "$MARKER" --from-literal=node="$(node_id "$c")" >/dev/null
    fi
    verify_cluster "$c"
  done
}

node_has_image() { docker exec "$1-control-plane" crictl inspecti -q "$2" >/dev/null 2>&1; }

# load_image copies a local image into a node. kind load cannot handle some
# multi-platform images of Docker's containerd store, so it has a fallback.
load_image() {
  local cluster="$1" image="$2"
  node_has_image "$cluster" "$image" && return 0
  kind load docker-image "$image" --name "$cluster" >/dev/null 2>&1 && return 0
  docker save "$image" | docker exec -i "$cluster-control-plane" \
    ctr --namespace=k8s.io images import - >/dev/null
}

# load_images copies what the profile's Pods need into the clusters.
load_images() {
  local c
  docker image inspect "$BUSYBOX_IMAGE" >/dev/null 2>&1 || docker pull -q "$BUSYBOX_IMAGE" >/dev/null
  for c in $(profile_clusters); do
    # A node can pull busybox itself, so failing to copy it is not fatal.
    { load_image "$c" "$BUSYBOX_IMAGE" || note "$c will pull $BUSYBOX_IMAGE"; } &
  done
  wait
  [[ "$PROFILE" == full ]] || return 0
  # Same tag, different content in each cluster, so one build at a time.
  for c in opscart-prod-east opscart-prod-central; do
    node_has_image "$c" "$DIGEST_IMAGE" && continue
    docker build -q --build-arg "VARIANT=${c#opscart-}" -t "$DIGEST_IMAGE" "$LAB_DIR/images/digest-demo" >/dev/null
    load_image "$c" "$DIGEST_IMAGE" || die "cannot load $DIGEST_IMAGE into $c"
  done
}

deploy() {
  local c cluster namespace dir started=$SECONDS
  for c in $(profile_clusters); do verify_cluster "$c"; done
  load_images
  while read -r cluster namespace dir; do
    note "$cluster/$namespace"
    ensure_namespace "$cluster" "$namespace"
    [[ "$dir" == - ]] || apply_dir "$cluster" "$dir"
  done < <(targets)
  note "deployed in $((SECONDS - started))s"
}

# settle waits for the runtime states the expected results describe.
settle() {
  local cluster namespace dir name
  while read -r cluster namespace dir; do
    case "$namespace" in
      dev-orders | qe-orders | e2e-orders | orders)
        local payment=payment-service
        [[ "$namespace" == e2e-orders ]] && payment=e2e-payment-service
        kc "$cluster" -n "$namespace" rollout status "deployment/$payment" --timeout=180s >/dev/null
        ;;
      payments)
        kc "$cluster" -n "$namespace" rollout status deployment/payments-worker --timeout=180s >/dev/null
        ;;
      lab-runtime)
        kc "$cluster" -n "$namespace" rollout status deployment/image-digest-demo --timeout=180s >/dev/null
        for name in health-demo restart-demo; do
          if [[ "$cluster" == opscart-prod-east ]]; then
            kc "$cluster" -n "$namespace" rollout status "deployment/$name" --timeout=180s >/dev/null
          else
            # These fail on purpose, and report it after their deadline.
            kc "$cluster" -n "$namespace" wait "deployment/$name" \
              --for=condition=Progressing=False --timeout=180s >/dev/null
          fi
        done
        ;;
    esac
  done < <(targets)
}

inventory() {
  local cluster namespace dir workloads configmaps total_w=0 total_c=0
  while read -r cluster namespace dir; do
    workloads="$(kc "$cluster" -n "$namespace" get deployments,statefulsets,daemonsets -o name 2>/dev/null | grep -c . || true)"
    # kube-root-ca.crt is created by Kubernetes, not by this laboratory.
    configmaps="$(kc "$cluster" -n "$namespace" get configmaps -o name | grep -vc '/kube-root-ca.crt$' || true)"
    echo "$cluster/$namespace: $workloads workloads, $configmaps authored ConfigMaps"
    total_w=$((total_w + workloads))
    total_c=$((total_c + configmaps))
  done < <(targets)
  echo "total: $total_w workloads, $total_c authored ConfigMaps"
}

verify() {
  local c
  for c in $(profile_clusters); do verify_cluster "$c"; done
  note "waiting for runtime states"
  settle
  inventory
  note "comparing with pkg/compare"
  (cd "$REPO_DIR" && go run ./examples/compare-lab/runner \
    -kubeconfig "$LAB_KUBECONFIG" -expected "$LAB_DIR/expected" -profile "$PROFILE")
}

status() {
  local c
  for c in "${LAB_CLUSTERS[@]}"; do
    cluster_exists "$c" || { echo "$c: does not exist"; continue; }
    verify_cluster "$c"
    echo "$c: context kind-$c"
    kc "$c" get nodes --no-headers
    echo "running Pods: $(kc "$c" get pods -A --field-selector=status.phase=Running --no-headers | grep -c . || true)"
    echo "running application Pods: $(kc "$c" get pods -A --no-headers \
      --field-selector=status.phase=Running,metadata.namespace!=kube-system,metadata.namespace!=local-path-storage 2>/dev/null | grep -c . || true)"
    docker stats --no-stream --format 'node: {{.CPUPerc}} CPU, {{.MemUsage}}' "$c-control-plane"
  done
  echo "kubeconfig: $LAB_KUBECONFIG"
}

destroy() {
  [[ "$CONFIRM" == opscart-compare-lab ]] ||
    die "destroy deletes the laboratory clusters; repeat with --confirm opscart-compare-lab"
  local c existing=()
  # Verify all before deleting any.
  for c in "${LAB_CLUSTERS[@]}"; do
    cluster_exists "$c" || continue
    verify_cluster "$c"
    existing+=("$c")
  done
  for c in ${existing[@]+"${existing[@]}"}; do
    kind delete cluster --name "$c" --kubeconfig "$LAB_KUBECONFIG"
    rm -f "$STATE_DIR/owner/$c"
  done
}

COMMAND="${1:-}"
[[ $# -gt 0 ]] && shift
PROFILE=smoke
CONFIRM=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 || die "--profile needs a value" ;;
    --confirm) CONFIRM="${2:-}"; shift 2 || die "--confirm needs a value" ;;
    *) usage; die "unknown argument $1" ;;
  esac
done
case "$PROFILE" in smoke | regional | full) ;; *) die "unknown profile $PROFILE" ;; esac

case "$COMMAND" in
  preflight | create | deploy | verify | status | destroy) init_state; "$COMMAND" ;;
  *) usage; exit 2 ;;
esac
