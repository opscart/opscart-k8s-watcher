package investigation

import (
	"slices"
	"strings"
)

// Prioritization decides which finding of one investigation an operator
// should act on first. Findings keep their tier (failure mechanism of the
// relevant execution, supporting, historical); within a tier they are
// ordered by specificity: how directly the evidence names what failed.
//
// A Kubernetes condition that by itself keeps the workload from running
// (a missing claim, an image or configuration failure, a start error,
// OOMKilled, eviction) stays first. A failure the application reported in
// the latest run of a failing container comes next: its operation,
// dependency, resource or code location says more than how Kubernetes saw
// the run end. A restart loop attributed to a failing probe by its pattern
// follows, then specific Kubernetes reports (a probe endpoint that rejects
// the request, a scheduler that cannot place the pod, a successful exit
// under restartPolicy Always), then the generic symptoms: exit
// codes, signals, backoff, probe errors and restarts. Reported failures
// that are simulated, logged while stopping, contradicted, or about a
// container with no failure of its own never outrank a symptom.
//
// Specificity orders; it never relates. Ranking an application failure
// first states nothing about what caused the Kubernetes state, and no
// finding's strength changes. Ties keep family order, then init containers
// before application containers, then container name, then the order the
// rules reported them in, so the same evidence yields the same primary
// finding whatever order unrelated containers were collected in.

// specificity ranks findings within a tier; lower ranks first.
type specificity int

const (
	specBlocker      specificity = iota // a Kubernetes condition that alone keeps the workload from running
	specApplication                     // a failure the application reported in a failing container's latest run
	specProbeRestart                    // a restart loop attributed to a probe the kubelet reports failing
	specKubernetes                      // a specific Kubernetes report short of a blocker
	specSymptom                         // how Kubernetes saw a failure: exit, signal, backoff, probe error, restart
	specAside                           // a reported failure that is simulated, logged while stopping, or about a healthy container
	specContext                         // a relationship or other context
)

// blockerFindings are Kubernetes findings that alone keep the workload from running.
var blockerFindings = []FindingCode{FindingClaimNotFound, FindingClaimUnknown, FindingVolumeMount, FindingVolumeAttach,
	FindingImagePull, FindingImageInvalid, FindingConfigMissing, FindingConfigError, FindingCreateError,
	FindingStartFailed, FindingOOMKilled, FindingEvicted}

// priority holds what specificity reads about the diagnosis.
type priority struct {
	obs     map[string]Observation
	failing map[string]bool // pod/container keys with a Kubernetes failure mechanism
	inits   map[string]bool // pod/container keys the pod specification runs as init containers
}

func containerKey(t Target) string { return t.PodUID + "/" + t.Container }

func (d *diagnosis) priority() priority {
	r := priority{obs: map[string]Observation{}, failing: map[string]bool{}, inits: map[string]bool{}}
	for _, o := range d.c.Evidence {
		r.obs[o.ID] = o
		if o.Code == CodeInitContainer {
			r.inits[containerKey(o.Target)] = true
		}
	}
	for _, f := range d.findings {
		if f.tier == tierMechanism && f.Target.Container != "" && r.log(f.Finding) == nil {
			r.failing[containerKey(f.Target)] = true
		}
	}
	return r
}

// log is the first application log observation a finding cites, if any.
func (r priority) log(f Finding) *Observation {
	for _, id := range f.Support {
		if o, ok := r.obs[id]; ok && applicationLog(o) {
			return &o
		}
	}
	return nil
}

// applicationLog reports an observation the application's own log made about
// the application. A probe's request in that log is evidence about the probe.
func applicationLog(o Observation) bool {
	return o.Source == SourceContainerLog && o.Code != CodeProbeRequestLogged
}

func (r priority) specificity(f Finding) specificity {
	if f.Code == FindingSameRun {
		return specContext
	}
	if o := r.log(f); o != nil {
		ff := o.Detail.Failure
		switch {
		case f.Code == FindingFailureConflicting:
			return specAside // a limit of the evidence
		case f.Strength == StrengthSimulated || ff.Disposition == DispositionSimulated, ff.Phase == PhaseShutdown:
			return specAside
		case len(r.failing) > 0 && !r.failing[containerKey(o.Target)]:
			return specAside // another container fails; this one reported an error
		}
		return specApplication
	}
	switch {
	case slices.Contains(blockerFindings, f.Code):
		return specBlocker
	case f.Code == FindingProbeRestart && f.Certainty == CertaintyProbable:
		return specProbeRestart
	case f.Code == FindingUnschedulable, f.Code == FindingExitsSuccessfully, r.probeRejected(f):
		return specKubernetes
	}
	if _, ok := FindingFamily(f.Code); ok {
		return specSymptom
	}
	return specContext
}

// probeRejected reports a probe finding whose endpoint answered 4xx: the
// probe request itself names what is wrong.
func (r priority) probeRejected(f Finding) bool {
	switch f.Code {
	case FindingLivenessFailing, FindingReadinessFailing, FindingStartupFailing:
	default:
		return false
	}
	for _, id := range f.Support {
		if o := r.obs[id]; probeKindOf(o.Code) != "" && o.Status >= 400 && o.Status < 500 {
			return true
		}
	}
	return false
}

// order returns the draft findings' indexes in priority order.
func (d *diagnosis) order() []int {
	r := d.priority()
	family := func(f draftFinding) int {
		if i := slices.Index(families, f.family); i >= 0 {
			return i
		}
		return len(families)
	}
	initFirst := func(f draftFinding) int {
		if r.inits[containerKey(f.Target)] {
			return 0
		}
		return 1
	}
	spec := make([]specificity, len(d.findings))
	for i, f := range d.findings {
		spec[i] = r.specificity(f.Finding)
	}
	order := make([]int, len(d.findings))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := d.findings[a], d.findings[b]
		switch {
		case x.tier != y.tier:
			return int(x.tier - y.tier)
		case x.lead != y.lead && x.lead:
			return -1
		case x.lead != y.lead:
			return 1
		case spec[a] != spec[b]:
			return int(spec[a] - spec[b])
		case family(x) != family(y):
			return family(x) - family(y)
		case initFirst(x) != initFirst(y):
			return initFirst(x) - initFirst(y)
		case x.Target.PodUID != y.Target.PodUID:
			return strings.Compare(x.Target.PodUID, y.Target.PodUID)
		}
		return strings.Compare(x.Target.Container, y.Target.Container)
	})
	return order
}
