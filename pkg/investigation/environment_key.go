package investigation

import "strings"

// Missing environment variables. An application that looks up an environment
// variable and stops because it is missing reports the variable's name; the pod
// specification says whether the container defines it. Only names are
// compared: no rule reads or reports a value.

// KeyLookup is how a failure report shows that the key it names is an
// environment variable. A key alone shows nothing: the same exception reports
// a key missing from any other map.
type KeyLookup string

const (
	// LookupRuntime: the language runtime's own frame for reading the
	// environment raised the failure.
	LookupRuntime KeyLookup = "runtime"
	// LookupStated: the message calls the key an environment variable.
	LookupStated KeyLookup = "stated"
)

func (k KeyLookup) valid() bool { return k == "" || k == LookupRuntime || k == LookupStated }

const (
	// CodeEnvironmentKey compares the key a failure names (Detail.Key) with
	// the container's specification: Detail.Reason is one of the values below
	// and Detail.Resource the object that may define it.
	CodeEnvironmentKey Code = "environment_key_checked"

	EnvironmentNotSet         = "not_set"         // no env entry and no envFrom source
	EnvironmentSet            = "set"             // an env entry has the name
	EnvironmentPossibleSource = "possible_source" // Detail.Resource may define it; its keys were not read

	// GapEnvironmentSource: an object whose keys were not read may define the variable.
	GapEnvironmentSource GapCode = "environment_source_not_read"
)

// serviceInjected reports a name Kubernetes itself gives the variables it
// injects for Services. The specification never shows those, so its silence
// proves nothing about them.
func serviceInjected(key string) bool {
	return strings.HasSuffix(key, "_SERVICE_HOST") || strings.Contains(key, "_SERVICE_PORT") ||
		strings.HasSuffix(key, "_PORT") || strings.Contains(key, "_PORT_")
}

// explainEnvironment states, for a failure that names an environment variable, what the
// container's specification shows of it. It is confirmed only when the
// runtime reported the lookup and nothing else could have defined the name.
func explainEnvironment(f *Finding, a *Recommendation, primary Observation, evidence []Observation) {
	key := primary.Detail.Key
	if key == "" || primary.Detail.Failure.Lookup == "" || primary.Detail.Failure.Disposition == DispositionSimulated {
		return
	}
	var checks, sources []Observation
	set := false
	for _, o := range evidence {
		if o.Code != CodeEnvironmentKey || o.Detail.Key != key || o.Target.PodUID != primary.Target.PodUID ||
			o.Target.Container != primary.Target.Container {
			continue
		}
		checks = append(checks, o)
		set = set || o.Detail.Reason == EnvironmentSet
		if o.Detail.Reason == EnvironmentPossibleSource {
			sources = append(sources, o)
		}
	}
	if len(checks) == 0 || set {
		return
	}
	where := "container " + primary.Target.Container
	lead := key + " is not set on " + where + ": its specification has no env entry with that name"
	f.Basis, f.Strength = BasisInferred, weakest(append([]Observation{primary}, checks...)...)
	f.Support = append(f.Support, ids(checks...)...)
	add := "Add " + key + " to the env of " + where + " in the workload's pod template"
	switch {
	case len(sources) > 0:
		f.Certainty = CertaintyProbable
		f.Limits = append(f.Limits, gap(GapEnvironmentSource, sources...))
		names := sourceNames(sources)
		lead = key + " is probably not set on " + where + ": no env entry defines it, and its other source is " + names +
			", whose keys OpsCart cannot read with its current permissions."
		add = "Check whether " + names + " has the key " + key + "; if not, add it there or to the env of " + where
	case serviceInjected(key):
		f.Certainty = CertaintyProbable
		f.Limits = append(f.Limits, gap(GapEnvironmentSource, checks...))
		lead += " and no envFrom source. Kubernetes injects variables with such names for Services that exist when the pod starts, so the specification alone does not settle it."
		add = "Check whether " + key + " belongs to a Service that did not exist when the pod started; if not, " + lowerFirst(add)
	case primary.Detail.Failure.Lookup != LookupRuntime:
		f.Certainty = CertaintyProbable
		lead = key + " is probably not set on " + where + ": no env entry or envFrom source defines it, and the application's message calls it an environment variable."
	default:
		f.Certainty = CertaintyConfirmed
		f.Limits = without(f.Limits, GapCauseUnverified)
		lead += " and no envFrom source, and the application's lookup of it failed."
	}
	if s := lead + " " + f.Summary; len(s) <= maxSummaryLength {
		f.Summary = s
	} else {
		f.Summary = lead
	}
	a.Summary = add + ", or correct the name the application reads."
	a.Support = append(a.Support, ids(checks...)...)
}

func sourceNames(sources []Observation) string {
	var names []string
	for _, o := range sources {
		names = append(names, o.Detail.Resource.Kind+" "+o.Detail.Resource.Name)
	}
	return strings.Join(names, " or ")
}

func without(gaps []Gap, code GapCode) []Gap {
	var out []Gap
	for _, g := range gaps {
		if g.Code != code {
			out = append(out, g)
		}
	}
	return out
}
