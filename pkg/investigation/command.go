package investigation

// Command is a read-only kubectl command a recommendation proposes, held as
// structured fields rather than shell text. The engine knows no kubeconfig:
// which context reaches Target.Cluster is the consumer's to resolve, and the
// consumer renders the command, quoting every field. A zero Command means
// the recommendation proposes none.
type Command struct {
	Verb      CommandVerb
	Kind      string // "pod" or "pvc"
	Name      string // empty only for "describe pvc": every claim in Namespace
	Namespace string
	Container string // logs only
	Previous  bool   // logs only: the previous run
}

// CommandVerb is one of the read-only kubectl verbs the rules propose.
type CommandVerb string

const (
	VerbLogs     CommandVerb = "logs"
	VerbDescribe CommandVerb = "describe"
)

// valid accepts only the shapes the rules build, naming the recommendation's
// own namespace and pod, so a command cannot point at another workload.
func (c Command) valid(t Target) bool {
	switch {
	case c == Command{}:
		return true
	case c.Namespace != t.Namespace || !objectName(c.Namespace) || (c.Name != "" && !objectName(c.Name)):
		return false
	case c.Verb == VerbDescribe && c.Kind == "pvc":
		return c.Container == "" && !c.Previous
	case c.Kind != "pod" || c.Name == "" || c.Name != t.PodName:
		return false
	case c.Verb == VerbDescribe:
		return c.Container == "" && !c.Previous
	case c.Verb == VerbLogs:
		return objectName(c.Container) && (t.Container == "" || t.Container == c.Container)
	}
	return false
}

// objectName accepts a Kubernetes object name: lower-case letters, digits,
// '-' and '.', at most 253 bytes.
func objectName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if b := s[i]; (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' && b != '.' {
			return false
		}
	}
	return true
}
