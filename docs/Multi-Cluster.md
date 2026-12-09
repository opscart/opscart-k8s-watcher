# Multi-cluster setup

One dashboard watches the contexts selected at startup. Use **Current Cluster** in the sidebar to switch the Overview and War Room. AI is optional and configured once per dashboard. See [AI investigation](AI-Investigation.md).

## Workstation

Point `KUBECONFIG` at one file or several. For Linux and macOS:

```bash
export KUBECONFIG="$HOME/.kube/east:$HOME/.kube/west"
```

For a Windows dashboard binary in Git Bash:

```bash
dir=$(cygpath -am "$HOME/.kube")
export KUBECONFIG="$dir/east;$dir/west"
```

Use the context names reported by the merged configuration:

```bash
kubectl config get-contexts
kubectl --context=east get namespaces
kubectl --context=west get namespaces
./opscart-dashboard --cluster east --clusters west --port 8081
```

For additional contexts use a comma-separated list in `--clusters`. If a request succeeds with an individual file and returns Unauthorized with the merged files, inspect the AUTHINFO column. Kubernetes uses the first definition for a shared name. Give different credentials unique user names and update each context's user reference. Likewise use distinct cluster names for different API servers.

## Helm

Provision an existing Secret in the dashboard namespace with one key per self-contained kubeconfig. Use credentials intended for the dashboard. Each target API server must be reachable from the dashboard pod and grant its identity the required read and watch permissions, including pod log reads when enabled. For exec authentication, the referenced executable must be installed in the runtime image. The v1.17.0 dashboard image does not include kubelogin.

Example values for a Secret with keys named east and west:

```yaml
kubeconfig:
  existingSecret: cluster-access
  keys: [east, west]
args:
  - --port=8080
  - --breakdown=deployment
  - --cluster=east
  - --clusters=west
```

The chart mounts only the selected files read-only and sets the Linux kubeconfig search path. The args list replaces the chart defaults, so include the flags your deployment uses. A single merged kubeconfig also works with a Secret key named `config` and the default keys list.

To verify a central deployment, switch to the remote context, open a known incident, and compare its focus pod and previous-run log with kubectl for that context. Use a restarted container for this check.
