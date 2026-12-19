package investigation

// classifyRead binds a current log read after its pod scope. A denial is the
// result of an attempted read: it has no lines and may have no run ID, so it is
// honored for the matching pod and container without a run check. Other
// outcomes bind to the current run by container ID or by the attempt time.
func (a *assessor) classifyRead(ev Evidence) {
	c, ok := a.named(ev)
	if !ok {
		return
	}
	when := ev.CollectedAt
	if when.IsZero() {
		when = ev.At
	}
	switch ev.Outcome {
	case ReadDenied:
		a.reads = append(a.reads, item{ev: ev, c: c, when: when})
	case ReadLines, ReadEmpty, ReadTimeout:
		match, gap := bindRun(c.Run, ev.ContainerID, when)
		if match == runExcluded {
			a.gap(gap, ev.ID)
			return
		}
		a.reads = append(a.reads, item{ev, c, when, match})
	default:
		a.gap(GapUnsupported, ev.ID)
	}
}

// logs summarizes the current log evidence of one container. Denied (no
// permission), empty (no data) and timed out (no answer) stay distinct.
type logs struct {
	inspected, denied bool
	empty             string // ID of the latest data read, if it was empty
	token             *item
}

// logState reports one container's log evidence and records it. A token
// failure is found by analyzing a log, so it also marks the log inspected.
func (a *assessor) logState(name string) logs {
	var state logs
	var data []item
	for _, r := range a.reads {
		switch {
		case r.c.Name != name:
			a.gap(GapOtherContainer, r.ev.ID)
		case r.ev.Outcome == ReadDenied:
			state.denied = true
			a.gap(GapLogDenied, r.ev.ID)
		case r.ev.Outcome == ReadTimeout:
			a.gap(GapLogTimeout, r.ev.ID)
		default:
			data = append(data, r)
		}
	}
	if read, ok := latest(data); ok {
		state.inspected = true
		if read.ev.Outcome == ReadEmpty {
			state.empty = read.ev.ID
			a.observe(Observation{Code: CodeLogEmpty, Source: SourceContainerLog,
				Strength: StrengthObserved, EvidenceAt: read.ev.At,
				CollectedAt: read.ev.CollectedAt, Target: a.target(read.c),
				Support: []string{read.ev.ID}})
		}
	}
	var tokens []item
	for _, t := range a.tokens {
		if t.c.Name == name {
			tokens = append(tokens, t)
		} else {
			a.gap(GapOtherContainer, t.ev.ID)
		}
	}
	if token, ok := latest(tokens); ok {
		state.inspected, state.token = true, &token
		a.observeToken(token)
	}
	return state
}

// observeToken reports a token failure from an application log. The log line
// is the application's report, so even the HTTP status is not observed
// independently. Expiry stays reported or simulated, never established.
func (a *assessor) observeToken(t item) {
	o := Observation{Code: CodeTokenRejected, Source: SourceContainerLog,
		Strength: StrengthReported, EvidenceAt: t.ev.At, CollectedAt: t.ev.CollectedAt,
		Target: a.target(t.c), Support: []string{t.ev.ID}, Status: t.ev.Status}
	a.observe(o)
	switch t.ev.Expiry {
	case ExpiryReported:
		o.Code, o.Status = CodeExpiryReported, 0
		a.observe(o)
	case ExpirySimulated:
		o.Code, o.Strength, o.Status = CodeExpirySimulated, StrengthSimulated, 0
		a.observe(o)
	}
}

// canRead is the single rule for every path that proposes a current log read.
// It requires enabled logs, no denial for this pod and container, a log not
// yet inspected, a running container, and enough identity for an executor to
// confirm it reads this run: the run's container ID or start. The pod UID is
// already known, since every path starts from a probe event bound to it.
func (a *assessor) canRead(c Container, state logs) bool {
	switch {
	case a.in.Access.LogsDisabled || state.denied || state.inspected:
		return false
	case !c.Running:
		a.gap(GapNotRunning, a.in.Pod.ID)
		return false
	case c.Run.ContainerID == "" && c.Run.StartedAt.IsZero():
		a.gap(GapUnknownRun)
		return false
	}
	return true
}

// proposeRead proposes reading c's current log, citing the probe event and the
// pod status that shows the container running with a known run.
func (a *assessor) proposeRead(c Container, probeID string) StopReason {
	return a.propose(CheckCurrentLog, a.target(c), probeID, a.in.Pod.ID)
}
