package investigation

import "time"

// kubeView indexes a Case's Kubernetes observations by pod and container in
// collection order. A pod is current only when the Case holds a status
// observation for it; other evidence about a pod is excluded as about a
// replaced pod, so an earlier pod's events never explain a later pod's state.
type kubeView struct {
	pods     []*podView
	replaced []Observation // pod-bound evidence without a current pod status
}

type podView struct {
	key        string
	target     Target // pod-scoped: no container or run
	current    bool
	containers []*containerView

	policy, unscheduled, evicted, eventsFailed *Observation
	scheduling                                 []Observation // FailedScheduling events
	blockers, volumes, pressure, pullSecrets   []Observation
	claims                                     []Observation // claim lookups
	unattributed                               []Observation // probe events naming no container
}

type containerView struct {
	name   string
	pod    *podView
	target Target // container-scoped: no run

	role, spec                *Observation
	waiting, unready, ready   *Observation
	previous, terminated      *Observation // last termination; current terminated state
	probes                    map[string]Observation
	failures                  map[string][]Observation // probe failure events by kind
	kills, pulls, missingRefs []Observation
	probeRequests             []Observation // probe requests its own log records
}

// status codes make a pod current.
func statusCode(c Code) bool {
	switch c {
	case CodeContainerWaiting, CodeContainerTerminated, CodeRunningReady, CodeRunningUnready,
		CodePodUnscheduled, CodePodEvicted:
		return true
	}
	return false
}

func probeKindOf(c Code) string {
	switch c {
	case CodeLivenessFailed:
		return ProbeLiveness
	case CodeStartupFailed:
		return ProbeStartup
	case CodeProbeFailed:
		return ProbeReadiness
	}
	return ""
}

func newKubeView(c Case) kubeView {
	var v kubeView
	byKey := map[string]*podView{}
	for _, o := range c.Evidence {
		key := podKey(o.Target)
		if key == "" || !kubernetesCode(o.Code) {
			continue
		}
		p := byKey[key]
		if p == nil {
			t := o.Target
			t.Container, t.Run, t.Recency = "", Run{}, RecencyUnknown
			p = &podView{key: key, target: t}
			byKey[key] = p
			v.pods = append(v.pods, p)
		}
		p.current = p.current || statusCode(o.Code)
	}
	for _, o := range c.Evidence {
		p := byKey[podKey(o.Target)]
		if p == nil || !kubernetesCode(o.Code) {
			continue
		}
		if !p.current {
			v.replaced = append(v.replaced, o)
			continue
		}
		p.add(o)
	}
	return v
}

// podKey binds evidence to one pod incarnation: by UID when known.
func podKey(t Target) string {
	switch {
	case t.PodUID != "":
		return "uid:" + t.PodUID
	case t.PodName != "":
		return "name:" + t.PodName
	}
	return ""
}

func kubernetesCode(c Code) bool {
	switch c {
	case CodeRestartPolicy, CodeContainerSpec, CodeProbeConfigured, CodeLivenessFailed,
		CodeStartupFailed, CodeProbeFailed, CodeProbeRestart, CodeImagePullFailed,
		CodePullSecretReferenced, CodeConfigMissing, CodeSchedulingFailed, CodeSchedulingBlocker,
		CodeVolumeFailed, CodeNodePressure, CodeEventLookupFailed, CodeInitContainer,
		CodeClaimFound, CodeClaimNotFound, CodeClaimLookupFailed, CodeProbeRequestLogged:
		return true
	}
	return statusCode(c)
}

func (p *podView) add(o Observation) {
	ref := func(dst **Observation) {
		if *dst == nil {
			x := o
			*dst = &x
		}
	}
	switch o.Code {
	case CodeRestartPolicy:
		ref(&p.policy)
		return
	case CodePodUnscheduled:
		ref(&p.unscheduled)
		return
	case CodePodEvicted:
		ref(&p.evicted)
		return
	case CodeEventLookupFailed:
		ref(&p.eventsFailed)
		return
	case CodeSchedulingFailed:
		p.scheduling = append(p.scheduling, o)
		return
	case CodeSchedulingBlocker:
		p.blockers = append(p.blockers, o)
		return
	case CodeVolumeFailed:
		p.volumes = append(p.volumes, o)
		return
	case CodeNodePressure:
		p.pressure = append(p.pressure, o)
		return
	case CodePullSecretReferenced:
		p.pullSecrets = append(p.pullSecrets, o)
		return
	case CodeClaimFound, CodeClaimNotFound, CodeClaimLookupFailed:
		p.claims = append(p.claims, o)
		return
	}
	if o.Target.Container == "" {
		if probeKindOf(o.Code) != "" {
			p.unattributed = append(p.unattributed, o)
		}
		return
	}
	cv := p.container(o.Target)
	latest := func(dst **Observation) { x := o; *dst = &x } // later collection wins
	switch o.Code {
	case CodeInitContainer:
		ref(&cv.role)
	case CodeContainerSpec:
		ref(&cv.spec)
	case CodeContainerWaiting:
		latest(&cv.waiting)
	case CodeRunningUnready:
		latest(&cv.unready)
	case CodeRunningReady:
		latest(&cv.ready)
	case CodeContainerTerminated:
		if o.Target.Recency == RecencyCurrent {
			latest(&cv.terminated)
		} else {
			latest(&cv.previous)
		}
	case CodeProbeConfigured:
		if _, seen := cv.probes[o.Detail.Probe.Kind]; !seen && o.Detail.Probe.Kind != "" {
			cv.probes[o.Detail.Probe.Kind] = o
		}
	case CodeLivenessFailed, CodeStartupFailed, CodeProbeFailed:
		cv.failures[probeKindOf(o.Code)] = append(cv.failures[probeKindOf(o.Code)], o)
	case CodeProbeRestart:
		cv.kills = append(cv.kills, o)
	case CodeProbeRequestLogged:
		cv.probeRequests = append(cv.probeRequests, o)
	case CodeImagePullFailed:
		cv.pulls = append(cv.pulls, o)
	case CodeConfigMissing:
		cv.missingRefs = append(cv.missingRefs, o)
	}
}

func (p *podView) container(t Target) *containerView {
	for _, cv := range p.containers {
		if cv.name == t.Container {
			return cv
		}
	}
	ct := t
	ct.Run, ct.Recency = Run{}, RecencyUnknown
	cv := &containerView{name: t.Container, pod: p, target: ct,
		probes: map[string]Observation{}, failures: map[string][]Observation{}}
	p.containers = append(p.containers, cv)
	return cv
}

// lastRun is how the container's latest run ended: its current terminated
// state, else its last termination.
func (cv *containerView) lastRun() *Observation {
	if cv.terminated != nil {
		return cv.terminated
	}
	return cv.previous
}

// running is the container's current running state, ready or not.
func (cv *containerView) running() *Observation {
	if cv.unready != nil {
		return cv.unready
	}
	return cv.ready
}

func (cv *containerView) waitingFor(reasons ...string) bool {
	if cv.waiting == nil {
		return false
	}
	for _, r := range reasons {
		if cv.waiting.Detail.Reason == r {
			return true
		}
	}
	return false
}

// restarts is the restart count the current state reports.
func (cv *containerView) restarts() (int, bool) {
	for _, o := range []*Observation{cv.waiting, cv.unready, cv.ready, cv.terminated} {
		if o != nil && o.Target.Run.RestartsKnown {
			return o.Target.Run.Restarts, true
		}
	}
	return 0, false
}

// runTier ranks a terminated run: it is the failure mechanism while the
// container waits or stays terminated, supports a running but unready
// container, and is history once the container is ready again.
func (cv *containerView) runTier() tier {
	switch {
	case cv.ready != nil:
		return tierHistorical
	case cv.unready != nil:
		return tierSupporting
	}
	return tierMechanism
}

// probeKill returns the latest kubelet Killing event for a failed probe of
// kind (any kind when empty) timed within run: at or after its start and no
// later than its finish plus the clock skew tolerated between components. An
// event without a time, or a run without a start or finish, binds nothing.
func (cv *containerView) probeKill(run *Observation, kind string) (Observation, bool) {
	if run == nil || run.Target.Run.StartedAt.IsZero() || run.EvidenceAt.IsZero() {
		return Observation{}, false
	}
	var found Observation
	ok := false
	for _, k := range cv.kills {
		at := k.EvidenceAt
		if (kind != "" && k.Detail.Probe.Kind != kind) || at.IsZero() ||
			at.Before(run.Target.Run.StartedAt) || at.After(run.EvidenceAt.Add(clockSkew)) {
			continue
		}
		if !ok || !at.Before(found.EvidenceAt) {
			found, ok = k, true
		}
	}
	return found, ok
}

// clockSkew bounds how far the kubelet's event and status clocks may differ.
const clockSkew = 5 * time.Second

// latestTimed returns the observation with the latest known EvidenceAt; ties
// and unknown times fall back to collection order.
func latestTimed(obs []Observation) (Observation, bool) {
	if len(obs) == 0 {
		return Observation{}, false
	}
	best := obs[0]
	for _, o := range obs[1:] {
		if o.EvidenceAt.IsZero() && !best.EvidenceAt.IsZero() {
			continue
		}
		if best.EvidenceAt.IsZero() || !o.EvidenceAt.Before(best.EvidenceAt) {
			best = o
		}
	}
	return best, true
}
