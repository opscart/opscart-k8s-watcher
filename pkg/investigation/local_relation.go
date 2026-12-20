package investigation

import "slices"

// relate relates each application finding to each Kubernetes mechanism of
// the same pod. Only identity decides: pod UID, container and run container
// ID. A finding that connects both through its own evidence establishes the
// relationship; no rule infers one across sources today.
func (l *localDiagnosis) relate() {
	for _, ai := range l.apps {
		app := l.findings[ai].Finding
		lo, ok := l.logObservation(app)
		if !ok || app.Basis != BasisDirect {
			continue // an inferred finding explains the direct one it cites
		}
		for ki := range l.findings[:l.kube] {
			k := l.findings[ki]
			if k.tier != tierMechanism || k.Target.Container == "" || k.Target.PodUID != lo.Target.PodUID {
				continue
			}
			kr, known := l.runOf(k.Finding)
			switch {
			case l.established(ki, ai, lo):
				l.relations = append(l.relations, draftRelation{k: ki, a: ai, statement: -1, kind: RelationEstablished})
			case k.Target.Container != lo.Target.Container:
				l.independent(ki, ai, GapOtherContainer)
			case !known || lo.Target.Run.ContainerID == "":
				// Neither the same nor another run: nothing is related.
			case kr.Target.Run.ContainerID != lo.Target.Run.ContainerID:
				l.independent(ki, ai, GapPreviousRun)
			default:
				l.sameRun(ki, ai, kr, lo)
			}
		}
	}
}

func (l *localDiagnosis) independent(k, a int, why GapCode) {
	l.relations = append(l.relations, draftRelation{k: k, a: a, statement: -1, kind: RelationIndependent, gap: why})
}

// established reports an inferred finding, other than the two, that cites
// the application finding's log observation and a runtime observation of the
// Kubernetes finding: its own evidence connects both. Shared configuration,
// such as the container's role, connects nothing.
func (l *localDiagnosis) established(ki, ai int, lo Observation) bool {
	k := l.findings[ki].Finding
	runtime := func(id string) bool { o, ok := l.obs[id]; return ok && o.Source != SourceConfig }
	for i, f := range l.findings {
		if i == ki || i == ai || f.Basis != BasisInferred || f.Code == FindingSameRun || !slices.Contains(f.Support, lo.ID) {
			continue
		}
		if slices.ContainsFunc(k.Support, func(id string) bool { return runtime(id) && slices.Contains(f.Support, id) }) {
			return true
		}
	}
	return false
}

// sameRun states a possible relationship and the check that would
// establish it. A readiness check that the analyzed log already answered for
// the same run is superseded by that check.
func (l *localDiagnosis) sameRun(ki, ai int, kr, lo Observation) {
	k := l.findings[ki].Finding
	support := []Observation{l.obs[k.Support[0]]}
	if kr.ID != support[0].ID {
		support = append(support, kr)
	}
	support = append(support, lo)
	strength := StrengthCorrelated
	if w := weakest(support...); strengthRank(w) < strengthRank(strength) {
		strength = w
	}
	cv := l.containerOf(lo.Target)
	noun := "container " + k.Target.Container
	if cv != nil {
		noun = cv.lowerNoun()
	}
	request, failed := requestPhrase(lo)
	mechanism, check := mechanismPhrase(k.Code)
	f := Finding{Code: FindingSameRun, Basis: BasisInferred, Strength: strength, Target: k.Target,
		Support: ids(support...), Limits: []Gap{gap(GapCauseUnverified)},
		Summary: "The application's failed " + request + failed + " and " + mechanism + " were both observed in the " +
			runPhrase(lo) + " of " + noun + "; the evidence does not establish that one caused the other."}
	si := l.find(tierSupporting, f)
	l.findings[si].lead = true // the caveat on the findings it relates comes first among supporting ones
	a := Recommendation{Kind: ActionNextCheck, Code: check, Target: k.Target, Support: ids(support...),
		Limits: []Gap{gap(GapCauseUnverified)}}
	switch check {
	case ActionCode(CheckReadinessDep):
		a.Summary = "Check whether the readiness endpoint" + readinessPath(l, k) + " of " + noun +
			" reports the outcome of the " + request + ", which failed" + failed +
			", for example in the application's readiness logic or documentation; until that is shown, treat the two failures as separate."
		l.drop(func(x draftAction) bool {
			return x.Code == ActionCheckProbeHealth && slices.Contains(x.findings, ki)
		})
	case ActionCheckExitRelation:
		a.Summary = "Check whether the application in " + noun + " exits when its " + request + " fails" + failed +
			", for example in its error handling or the log lines immediately before the exit;" +
			" the exit and the logged failure are not shown to be related."
	default:
		a.Summary = "Check whether the application's failed " + request + failed + " and " + mechanism + " in " + noun +
			" share a cause before acting on either as the explanation of the other."
	}
	l.act(a, ki, ai, si)
	l.relations = append(l.relations, draftRelation{k: ki, a: ai, statement: si, kind: RelationPossible,
		gap: GapCauseUnverified})
}

// requestPhrase names an application request by its structured values
// only, as "acquire_token request to mock-identity", and its failure as
// " (HTTP 401)".
func requestPhrase(o Observation) (request, failed string) {
	d := o.Detail
	request = "request"
	if d.Operation != "" {
		request = d.Operation + " " + request
	}
	if d.Dependency != "" {
		request += " to " + d.Dependency
	}
	if o.Status != 0 {
		failed = " (HTTP " + itoa(o.Status) + ")"
	}
	return request, failed
}

// mechanismPhrase names a Kubernetes mechanism and the check that would
// relate an application failure to it.
func mechanismPhrase(code FindingCode) (string, ActionCode) {
	switch code {
	case FindingReadinessFailing:
		return "the readiness probe failure", ActionCode(CheckReadinessDep)
	case FindingLivenessFailing:
		return "the liveness probe failure", ActionCheckFailureRelation
	case FindingStartupFailing:
		return "the startup probe failure", ActionCheckFailureRelation
	}
	if family, _ := FindingFamily(code); family == FamilyTermination || family == FamilyMemory {
		return "the run's termination", ActionCheckExitRelation
	}
	return "the Kubernetes failure", ActionCheckFailureRelation
}

// readinessPath is " <path>" when a cited readiness probe configuration
// names one.
func readinessPath(l *localDiagnosis, f Finding) string {
	for _, id := range f.Support {
		if o := l.obs[id]; o.Code == CodeProbeConfigured && o.Detail.Probe.Kind == ProbeReadiness && o.Detail.Path != "" {
			return " " + o.Detail.Path
		}
	}
	return ""
}
