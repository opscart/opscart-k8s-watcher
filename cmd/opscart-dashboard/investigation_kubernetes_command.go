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

// pageCommandContext appends the cluster's kubeconfig context to every
// read-only kubectl command of an investigation page, from the same mapping
// renderCommand uses, and sets the page's placeholder note when the cluster
// has no mapped context. Commands are built with their names quoted by
// shellQuote; one that already names a context is left as it is.
func (srv *server) pageCommandContext(cluster string, data *investigationPageData) {
	context, mapped := srv.kubectlContexts[cluster]
	target := kubectlContextPlaceholder
	if mapped && context != "" {
		target = shellQuote(context)
	} else {
		data.CommandNote = "OpsCart cluster " + displayName(cluster) + " is not mapped to a kubeconfig context. Replace " +
			kubectlContextPlaceholder + " with the context for that cluster before running; do not rely on kubectl's current context."
	}
	with := func(command string) string {
		if command == "" || strings.Contains(command, " --context ") {
			return command
		}
		return command + " --context " + target
	}
	data.DescribeCommand = with(data.DescribeCommand)
	for i := range data.Commands {
		data.Commands[i] = with(data.Commands[i])
	}
	for i := range data.Hints {
		data.Hints[i].Command = with(data.Hints[i].Command)
	}
}
