# Shared safety checks of the Compare laboratory. Sourced by lab.sh.
# Every check fails closed: a script stops when identity cannot be shown.

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "$LAB_DIR/../.." && pwd)"
STATE_DIR="${OPSCART_COMPARE_LAB_STATE:-$HOME/.opscart-compare-lab}"
LAB_CLUSTERS=(opscart-nonprod opscart-prod-east opscart-prod-central)
MARKER=opscart-compare-lab-owner
OWNER_LABEL=opscart.io/compare-lab

die() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "==> $*"; }

init_state() {
  case "$STATE_DIR" in
    /*) ;;
    *) die "OPSCART_COMPARE_LAB_STATE must be an absolute path" ;;
  esac
  case "$STATE_DIR/" in
    "$REPO_DIR"/*) die "the laboratory state directory must be outside the repository" ;;
    "$HOME"/.kube/*) die "the laboratory state directory must not be ~/.kube" ;;
  esac
  mkdir -p "$STATE_DIR/owner"
  chmod 700 "$STATE_DIR"
  LAB_KUBECONFIG="$STATE_DIR/kubeconfig"
  # Nothing below may read or write the default kubeconfig.
  export KUBECONFIG="$LAB_KUBECONFIG"
}

require_lab_name() {
  local c
  for c in "${LAB_CLUSTERS[@]}"; do [[ "$1" == "$c" ]] && return 0; done
  die "'$1' is not a laboratory cluster"
}

cluster_exists() {
  local list
  list="$(kind get clusters 2>/dev/null)" || die "cannot list Kind clusters"
  grep -qx -- "$1" <<<"$list"
}

node_id() { docker inspect --format '{{.Id}}' "$1-control-plane"; }

kc() {
  local cluster="$1"
  shift
  require_lab_name "$cluster"
  kubectl --kubeconfig "$LAB_KUBECONFIG" --context "kind-$cluster" "$@"
}

# verify_endpoint shows that the context of a cluster this laboratory created
# still leads to that cluster's local node.
verify_endpoint() {
  local cluster="$1" id recorded label port server
  require_lab_name "$cluster"
  cluster_exists "$cluster" || die "Kind cluster $cluster does not exist"
  recorded="$(cat "$STATE_DIR/owner/$cluster" 2>/dev/null)" ||
    die "$cluster exists, but this laboratory did not create it; refusing to touch it"
  id="$(node_id "$cluster")" || die "cannot inspect the node of $cluster"
  [[ "$id" == "$recorded" ]] || die "$cluster is not the cluster this laboratory created"
  label="$(docker inspect --format '{{index .Config.Labels "io.x-k8s.kind.cluster"}}' "$id")"
  [[ "$label" == "$cluster" ]] || die "the node of $cluster has another Kind cluster label"
  port="$(docker port "$id" 6443/tcp | head -1)"
  server="$(kubectl --kubeconfig "$LAB_KUBECONFIG" config view \
    -o "jsonpath={.clusters[?(@.name==\"kind-$cluster\")].cluster.server}")"
  [[ "$port" == 127.0.0.1:* && "$server" == "https://$port" ]] ||
    die "context kind-$cluster does not point at the local node of $cluster"
}

# verify_cluster also requires the marker inside the cluster. Call it before
# anything that writes or deletes.
verify_cluster() {
  verify_endpoint "$1"
  local marked
  marked="$(kc "$1" -n kube-system get configmap "$MARKER" -o 'jsonpath={.data.node}')" ||
    die "$1 has no laboratory ownership marker"
  [[ "$marked" == "$(cat "$STATE_DIR/owner/$1")" ]] || die "$1 carries another laboratory's marker"
}

# ensure_namespace creates a laboratory namespace, and refuses one that exists
# without the ownership label.
ensure_namespace() {
  local cluster="$1" namespace="$2" found owner
  found="$(kc "$cluster" get namespace "$namespace" --ignore-not-found -o name)"
  if [[ -n "$found" ]]; then
    owner="$(kc "$cluster" get namespace "$namespace" -o "jsonpath={.metadata.labels.opscart\\.io/compare-lab}")"
    [[ "$owner" == "true" ]] || die "namespace $namespace in $cluster is not owned by this laboratory"
    return 0
  fi
  printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    %s: "true"\n' \
    "$namespace" "$OWNER_LABEL" | kc "$cluster" create -f - >/dev/null
}

# apply_dir applies one kustomization. Server-side apply reports a conflict
# instead of overwriting a field that someone else changed.
apply_dir() {
  local cluster="$1" dir="$2" rendered
  rendered="$(kubectl kustomize "$LAB_DIR/$dir")" || die "cannot render $dir"
  kc "$cluster" apply --server-side --field-manager=opscart-compare-lab -f - <<<"$rendered" >/dev/null
}
