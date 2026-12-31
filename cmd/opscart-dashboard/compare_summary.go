package main

import (
	"html/template"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

// The main table names a difference briefly. Details and exports keep the full
// field and location.

// containerCount is how many containers of each list a workload declares, the
// larger of the two sides.
type containerCount struct{ regular, init int }

type containerCounts map[string]containerCount

func containerKey(kind compare.Kind, name string) string { return string(kind) + "/" + name }

func (c containerCounts) add(kind compare.Kind, name string, regular, init int) {
	key := containerKey(kind, name)
	c[key] = containerCount{max(c[key].regular, regular), max(c[key].init, init)}
}

// countContainers reads the two compared namespaces from their snapshots. It
// only decides whether a label needs a container's name.
func countContainers(sides ...compare.Side) containerCounts {
	out := containerCounts{}
	for _, side := range sides {
		if side.Snapshot == nil {
			continue
		}
		var resources clusterstate.ClusterResources = side.Snapshot.Resources()
		for _, d := range resources.Deployments {
			if d.Namespace == side.Namespace {
				out.add(compare.Deployment, d.Name,
					len(d.Spec.Template.Spec.Containers), len(d.Spec.Template.Spec.InitContainers))
			}
		}
		for _, s := range resources.StatefulSets {
			if s.Namespace == side.Namespace {
				out.add(compare.StatefulSet, s.Name,
					len(s.Spec.Template.Spec.Containers), len(s.Spec.Template.Spec.InitContainers))
			}
		}
		for _, d := range resources.DaemonSets {
			if d.Namespace == side.Namespace {
				out.add(compare.DaemonSet, d.Name,
					len(d.Spec.Template.Spec.Containers), len(d.Spec.Template.Spec.InitContainers))
			}
		}
	}
	return out
}

var compareShortLabels = map[compare.FieldID]string{
	compare.FieldEnvConfigMapName:    "ConfigMap reference",
	compare.FieldEnvConfigMapKey:     "ConfigMap key reference",
	compare.FieldEnvSecretName:       "Secret reference",
	compare.FieldEnvSecretKey:        "Secret key reference",
	compare.FieldVolumeConfigMapName: "ConfigMap reference",
}

// summaryLabel is the field's name in the main table.
func summaryLabel(d compare.Difference) string {
	label, ok := compareShortLabels[d.Field]
	if !ok {
		label = compareFieldLabel(d.Field, d.Location.Probe)
	}
	// An envFrom source says in its value what it refers to.
	if d.Field == compare.FieldEnvFromSource {
		for _, kind := range []string{"ConfigMap", "Secret"} {
			if strings.HasPrefix(d.Reference.Text, kind+"/") || strings.HasPrefix(d.Target.Text, kind+"/") {
				label = kind + " reference"
			}
		}
	}
	switch d.Location.ContainerType {
	case compare.ContainerInit:
		return "Init container " + lowerFirst(label)
	case compare.ContainerSidecar:
		return "Sidecar " + lowerFirst(label)
	}
	return label
}

// lowerFirst leaves abbreviations and names such as CPU and ConfigMap alone.
func lowerFirst(s string) string {
	r := []rune(s)
	if len(r) < 2 || unicode.IsUpper(r[1]) || strings.HasPrefix(s, "ConfigMap") || strings.HasPrefix(s, "Secret") {
		return s
	}
	r[0] = unicode.ToLower(r[0])
	return string(r)
}

// summaryWhere keeps the context without which the label is ambiguous: a
// variable, volume or port, and the container unless it is the only one.
func summaryWhere(at compare.Location, count containerCount, counted bool) string {
	var parts []string
	only := counted && count.regular == 1
	if at.ContainerType == compare.ContainerInit || at.ContainerType == compare.ContainerSidecar {
		only = counted && count.init == 1
	}
	if at.Container != "" && !only {
		parts = append(parts, "container "+at.Container)
	}
	for _, s := range []string{at.Item, at.Key} {
		// "#2" only numbers an entry in a list.
		if s != "" && !strings.HasPrefix(s, "#") {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " · ")
}

// breakable escapes a name or value and lets it wrap after /, -, . and _.
func breakable(s string) template.HTML {
	var b strings.Builder
	last := 0
	for i, r := range s {
		if strings.ContainsRune("/-._", r) {
			b.WriteString(template.HTMLEscapeString(s[last : i+1]))
			b.WriteString("<wbr>")
			last = i + 1
		}
	}
	b.WriteString(template.HTMLEscapeString(s[last:]))
	return template.HTML(b.String()) // every piece is escaped above
}

// compareHealthLabel words a health comparison. Unknown stays unknown.
func compareHealthLabel(h compare.HealthStatus) string {
	switch h {
	case compare.HealthSame:
		return "agrees"
	case compare.HealthDifferent:
		return "differs"
	}
	return "unknown"
}

func (r compareRow) HealthText() string { return "Health " + compareHealthLabel(r.Health) }
