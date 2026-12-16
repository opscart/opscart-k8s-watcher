package main

import (
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	"github.com/spf13/cobra"
)

// kubectlContextPlaceholder is deliberately not a valid shell word: pasting
// the command unedited fails instead of silently targeting whatever context
// the operator's kubectl happens to have selected.
const kubectlContextPlaceholder = "<kubectl-context>"

// kubectlCommand is a read-only command offered for copying.
type kubectlCommand struct {
	Text        string
	Placeholder bool
	Note        string
}

// shellQuote quotes s as one POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// legacyKubectlContexts maps flag-configured clusters. In that mode the
// dashboard builds its client from the kubeconfig context of the same name,
// so the alias is the kubectl context. An empty name means "the kubeconfig's
// current context", which kubectl cannot be told to target by name.
func legacyKubectlContexts(names []string) map[string]string {
	contexts := make(map[string]string, len(names))
	for _, name := range names {
		if name != "" {
			contexts[name] = name
		}
	}
	return contexts
}

// dashboardKubectlContexts maps each dashboard cluster alias to a real
// kubeconfig context. Only kubeconfig-authenticated clusters declare one;
// in-cluster and workload-identity clusters have no kubectl context, so they
// are absent from the result.
func dashboardKubectlContexts(cmd *cobra.Command, names []string) (map[string]string, error) {
	if !cmd.Flags().Changed("clusters-config") {
		return legacyKubectlContexts(names), nil
	}
	path, err := cmd.Flags().GetString("clusters-config")
	if err != nil {
		return nil, err
	}
	cfg, err := clientconfig.Load(path)
	if err != nil {
		return nil, err
	}
	contexts := make(map[string]string, len(cfg.Clusters))
	for _, spec := range cfg.Clusters {
		if spec.Auth.Type == clientconfig.AuthKubeconfig && spec.Auth.Context != "" {
			contexts[spec.Name] = spec.Auth.Context
		}
	}
	return contexts, nil
}

// describeNodeCommand builds `kubectl describe node` for one node of one
// cluster. It is read-only and always names its context explicitly.
func (srv *server) describeNodeCommand(cluster, node string) kubectlCommand {
	context, ok := srv.kubectlContexts[cluster]
	cmd := kubectlCommand{Placeholder: !ok}
	if ok {
		cmd.Text = "kubectl describe node " + shellQuote(node) + " --context " + shellQuote(context)
		return cmd
	}
	cmd.Text = "kubectl describe node " + shellQuote(node) + " --context " + kubectlContextPlaceholder
	cmd.Note = "OpsCart cluster " + displayName(cluster) + " is not mapped to a kubeconfig context. " +
		"Replace " + kubectlContextPlaceholder + " with the context for this cluster before running."
	return cmd
}
