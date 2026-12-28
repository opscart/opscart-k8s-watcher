package investigation

import "slices"

// relate relates each application finding to each Kubernetes mechanism of
// the same pod. Only identity decides: pod UID, container and run container
// ID. A finding that connects both through its own evidence establishes the
// relationship; short of that, a confirmed failure that ended its run is a
// supported link (endsRun).
func (l *localDiagnosis) relate() {
	for _, ai := range l.apps {
		app := l.findings[ai].Finding
		lo, ok := l.logObservation(app)
		if app.Code == FindingFailuresUnseparated || app.Code == FindingFailureConflicting {
			continue // relating one of them to the run would single it out
		}
		if !ok || app.Basis != BasisDirect && app.Code != FindingApplicationFailure {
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
			case endsRun(app, k.Finding, lo) && !l.endUnseen(lo):
				l.relations = append(l.relations, draftRelation{k: ki, a: ai, statement: -1, kind: RelationSupported})
			default:
				l.sameRun(ki, ai, kr, lo)
			}
		}
	}
}

// endsRun reports that app, reported by lo, supports k as the exit it led to:
// a confirmed failure that nothing handled, after which the application did no
// more work, in a run that exited with an error of its own.
func endsRun(app, k Finding, lo Observation) bool {
	f := lo.Detail.Failure
	return app.Certainty == CertaintyConfirmed && k.Code == FindingExitNonZero &&
		f.Uncaught && !f.Continued && f.Disposition == DispositionNone
}

// endUnseen reports that the read lo cites did not examine what followed
// its leading failure.
func (l *localDiagnosis) endUnseen(lo Observation) bool {
	return slices.ContainsFunc(l.in.Reads, func(r LogRead) bool { return r.EndUnseen && slices.Contains(lo.Support, r.ID) })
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
	mechanism, check := mechanismPhrase(k.Code)
	f := Finding{Code: FindingSameRun, Basis: BasisInferred, Strength: strength, Target: k.Target,
		Support: ids(support...), Limits: []Gap{gap(GapCauseUnverified)}}
	a := Recommendation{Kind: ActionNextCheck, Code: check, Target: k.Target, Support: ids(support...),
		Limits: []Gap{gap(GapCauseUnverified)}}
	if lo.Code == CodeApplicationFailure {
		f.Summary, a.Summary = reportedRelation(lo, mechanism, check, noun, readinessPath(l, k))
	} else {
		f.Summary, a.Summary = requestRelation(lo, mechanism, check, noun, readinessPath(l, k))
	}
	si := l.find(tierSupporting, f)
	l.findings[si].lead = true // the caveat on the findings it relates comes first among supporting ones
	if check == ActionCode(CheckReadinessDep) {
		l.drop(func(x draftAction) bool {
			return x.Code == ActionCheckProbeHealth && slices.Contains(x.findings, ki)
		})
	}
	l.act(a, ki, ai, si)
	l.relations = append(l.relations, draftRelation{k: ki, a: ai, statement: si, kind: RelationPossible,
		gap: GapCauseUnverified})
}

// requestRelation words a possible relationship between a failed request
// and a Kubernetes mechanism, and the check that would establish it.
func requestRelation(lo Observation, mechanism string, check ActionCode, noun, path string) (finding, action string) {
	request, failed := requestPhrase(lo)
	finding = "The application's failed " + request + failed + " and " + mechanism + " were both observed in the " +
		runPhrase(lo) + " of " + noun + "; the evidence does not establish that one caused the other."
	switch check {
	case ActionCode(CheckReadinessDep):
		action = "Check whether the readiness endpoint" + path + " of " + noun +
			" reports the outcome of the " + request + ", which failed" + failed +
			", for example in the application's readiness logic or documentation; until that is shown, treat the two failures as separate."
	case ActionCheckExitRelation:
		action = "Check whether the application in " + noun + " exits when its " + request + " fails" + failed +
			", for example in its error handling or the log lines immediately before the exit;" +
			" the exit and the logged failure are not shown to be related."
	default:
		action = "Check whether the application's failed " + request + failed + " and " + mechanism + " in " + noun +
			" share a cause before acting on either as the explanation of the other."
	}
	return finding, action
}

// reportedRelation words a possible relationship between a failure the
// application reported and a Kubernetes mechanism, as "startup failure
// (OrderQueueNotFoundException)".
func reportedRelation(lo Observation, mechanism string, check ActionCode, noun, path string) (finding, action string) {
	report := "failure"
	switch f := lo.Detail.Failure; {
	case f.Disposition == DispositionSimulated:
		report = "simulated failure"
	case f.Phase == PhaseStartup:
		report = "startup failure"
	case f.Kind == KindPanic:
		report = "panic"
	case f.Kind == KindFatal:
		report = "fatal error"
	case f.Uncaught:
		report = "unhandled exception"
	}
	if lo.Detail.Exception != "" {
		report += " (" + simpleType(lo.Detail.Exception) + ")"
	}
	finding = "The application's reported " + report + " and " + mechanism + " were both observed in the " +
		runPhrase(lo) + " of " + noun + "; the evidence does not establish that one caused the other."
	switch check {
	case ActionCode(CheckReadinessDep):
		action = "Check whether the readiness endpoint" + path + " of " + noun + " fails because of the reported " + report +
			", for example in the application's readiness logic or documentation; until that is shown, treat the two failures as separate."
	case ActionCheckExitRelation:
		action = "Check whether the application in " + noun + " exits after it reports the " + report +
			", for example in its error handling or the log lines immediately before the exit;" +
			" the exit and the logged failure are not shown to be related."
	default:
		action = "Check whether the application's reported " + report + " and " + mechanism + " in " + noun +
			" share a cause before acting on either as the explanation of the other."
	}
	return finding, action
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
