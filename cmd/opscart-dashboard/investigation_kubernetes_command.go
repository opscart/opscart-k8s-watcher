package main

import (
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// investigationCommand renders a diagnosis command for one OpsCart cluster,
// using only the dashboard's authoritative alias-to-context mapping. The
// alias itself is never taken for a context.
func (srv *server) investigationCommand(cluster string, c investigation.Command) (kubectlCommand, bool) {
	context, mapped := srv.kubectlContexts[cluster]
	return renderCommand(c, cluster, context, mapped && context != "")
}

// renderCommand renders c as one read-only kubectl command, quoting every
// field as a single shell word. With a known context it names that context.
// Without one it uses kubectlContextPlaceholder, which is not a runnable
// shell word: a pasted command fails instead of reaching whatever context
// kubectl has selected. The note then says which cluster to select.
func renderCommand(c investigation.Command, cluster, context string, known bool) (kubectlCommand, bool) {
	verbs := map[investigation.CommandVerb]bool{investigation.VerbLogs: true, investigation.VerbDescribe: true}
	if !verbs[c.Verb] || (c.Kind != "pod" && c.Kind != "pvc") {
		return kubectlCommand{}, false // none proposed, or not a shape the rules build
	}
	words := []string{"kubectl", string(c.Verb)}
	if c.Verb != investigation.VerbLogs {
		words = append(words, c.Kind) // kubectl logs takes the pod name alone
	}
	if c.Name != "" {
		words = append(words, shellQuote(c.Name))
	}
	words = append(words, "-n", shellQuote(c.Namespace))
	if c.Container != "" {
		words = append(words, "-c", shellQuote(c.Container))
	}
	if c.Previous {
		words = append(words, "--previous")
	}
	cmd := kubectlCommand{Placeholder: !known}
	if known {
		cmd.Text = strings.Join(append(words, "--context", shellQuote(context)), " ")
		return cmd, true
	}
	cmd.Text = strings.Join(append(words, "--context", kubectlContextPlaceholder), " ")
	cmd.Note = "OpsCart cluster " + displayName(cluster) + " is not mapped to a kubeconfig context. Replace " +
		kubectlContextPlaceholder + " with the context for that cluster before running; do not rely on kubectl's current context."
	return cmd, true
}
