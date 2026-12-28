package investigation

import (
	"slices"
	"time"
)

// Local investigation combines the Kubernetes evidence of one Case with the
// observations of explicitly authorized application log reads into one
// Result. It reads nothing and calls no provider; the caller decides whether
// logs may be read, and nothing here implies that any part of the Result may
// leave the process.

// More read outcomes, for reads that LogRead describes. The planner treats
// them as unsupported evidence.
const (
	ReadUnavailable  ReadOutcome = "unavailable"  // answered: no log is retained or the run never started
	ReadFailed       ReadOutcome = "failed"       // the read failed otherwise
	ReadUnattributed ReadOutcome = "unattributed" // the run changed during the read; content discarded
)

// Log evidence vocabulary.
const (
	// CodeLogRead states that the read in Support was examined: Detail.Count
	// lines. Whether anything was recognized is in the observations that
	// cite the same read.
	CodeLogRead Code = "container_log_read"
	// GapLogPartial: the read was bounded or held records that could not be
	// classified safely, so part of the run's output was not examined.
	GapLogPartial GapCode = "log_coverage_partial"
)

// Relationship findings and actions.
const (
	// FindingSameRun relates an application failure and a Kubernetes failure
	// observed in the same verified run; it never states that one caused the
	// other.
	FindingSameRun FindingCode = "failures_in_same_run"

	ActionCheckExitRelation    ActionCode = "check_exit_on_failure"
	ActionCheckFailureRelation ActionCode = "check_failure_relationship"
)

// LogAccess is what the caller allowed for application logs.
type LogAccess string

const (
	LogsNotRequested LogAccess = "not_requested" // no read was asked for
	LogsDisabled     LogAccess = "disabled"      // local log reads are off
	LogsRequested    LogAccess = "requested"     // the operator asked; Reads says what happened
)

// LogRead describes one bounded log read of one container run that the
// caller made for a Case. Its observations are in the Case and cite ID.
// Target names the pod UID, container, recency and the run's container ID as
// the pod status reported them, never as the log content suggests. Lines,
// Recognized and Omitted are the classifier's counts for an examined read.
type LogRead struct {
	ID          string
	Target      Target
	Outcome     ReadOutcome
	CollectedAt time.Time
	Lines       int
	Recognized  int
	Omitted     int
	Truncated   bool
	// EndUnseen: records after the read's leading failure were not examined,
	// so nothing in the read supports that failure as the end of the run.
	EndUnseen bool
	// Output is the run's last output when nothing in the read was recognized
	// as a failure: sanitized, uninterpreted and used by no rule.
	Output ReportedReason `json:"-"`
}

// LocalInput is one local investigation: the Case and what happened to its
// application logs. At most maxLogReads reads are accepted.
type LocalInput struct {
	Case  Case
	Logs  LogAccess
	Reads []LogRead
}

const maxLogReads = 2

// Relationship is how an application finding relates to a Kubernetes
// finding of the same pod.
type Relationship string

const (
	// RelationEstablished: a finding's own evidence connects both.
	RelationEstablished Relationship = "established"
	// RelationSupported: a confirmed failure went unhandled in the run that
	// then exited with an error, which supports it as the reason for the exit.
	RelationSupported Relationship = "supported"
	// RelationPossible: both were observed in the same verified run, and the
	// cause is not established.
	RelationPossible Relationship = "possible"
	// RelationIndependent: they concern different runs, containers or pods.
	RelationIndependent Relationship = "independent"
)

// Relation relates two findings of a Local result. Statement is the finding
// that states a possible relationship, when there is one. Gap says what the
// evidence leaves open: an unverified cause, or why the findings concern
// different executions.
type Relation struct {
	Kubernetes  string // finding ID
	Application string // finding ID
	Kind        Relationship
	Statement   string
	Gap         GapCode
}

// Local is the result of one local investigation. Result is authoritative
// and passes Validate; Findings[0] is the primary finding (see
// prioritization.go) and Decision names the action, impact and recovery
// check that go with it. Matched is false when no rule applies, and Result
// is then zero.
type Local struct {
	Result    Result
	Matched   bool
	Relations []Relation
	Decision  Decision
}

// localRules interpret application log observations; Kubernetes families
// run first.
var localRules = []func(Case) (Result, bool, error){DiagnoseRoute, DiagnoseToken, DiagnoseApplicationFailure}

// DiagnoseLocal applies every Kubernetes family and the application log
// rules to in.Case and combines their findings by structured evidence:
//
//   - An application finding about the run that the container's status
//     reports as its latest is a failure mechanism of that run, and so is
//     one about the run that ended before it when the operator selected that
//     run (selected_run.go); one about any other earlier run is historical;
//     one whose run cannot be confirmed is kept with that limit.
//   - An application finding and a Kubernetes mechanism of the same verified
//     run are related as possible, in a finding of their own whose cause
//     stays unverified, with the check that would establish it. A confirmed
//     unhandled failure and its run's non-zero exit are related as supported,
//     which leaves no such check. Different
//     containers, runs or pods are independent. Names, times, restart
//     counts and statuses never relate findings.
//   - A Kubernetes check to inspect logs that an examined read already
//     covered is dropped when the read yielded a finding, and otherwise says
//     that the read was examined and its cause not recognized.
//   - Each read that was not examined, or that was bounded, is a gap.
//   - The most specific finding is primary (prioritization.go). When it is
//     an application failure, a recovery check names its operation and its
//     Kubernetes impact (Decision).
//
// No combination raises a finding's strength. IDs, ordering and bounds are
// those of DiagnoseKubernetes. See Case for the contract.
func DiagnoseLocal(in LocalInput) (Local, error) {
	c, err := in.withReads()
	if err != nil {
		return Local{}, err
	}
	d, err := runFamilies(c, families...)
	if err != nil {
		return Local{}, err
	}
	l := &localDiagnosis{diagnosis: d, in: in, kube: len(d.findings), obs: map[string]Observation{}}
	for _, o := range c.Evidence {
		l.obs[o.ID] = o
	}
	for _, rule := range localRules {
		r, matched, err := rule(c)
		if err != nil {
			return Local{}, err
		}
		if matched {
			l.adopt(r)
		}
	}
	l.raiseSelectedEnd()
	l.relate()
	l.coverLogChecks()
	l.readGaps()
	if d.empty() {
		return Local{}, nil
	}
	var impact []int
	if order := d.order(); len(order) > 0 {
		impact = l.impacts(order, order[0])
		l.verifyRecovery(order[0], impact)
	}
	r, ids, err := d.assemble()
	if err != nil {
		return Local{}, err
	}
	out := Local{Result: r, Matched: true, Decision: l.decide(r, ids, impact)}
	for _, rel := range l.relations {
		k, kok := ids[rel.k]
		a, aok := ids[rel.a]
		if !kok || !aok {
			continue // omitted by the result bounds
		}
		x := Relation{Kubernetes: k, Application: a, Kind: rel.kind, Gap: rel.gap}
		if s, ok := ids[rel.statement]; ok && rel.statement >= 0 {
			x.Statement = s
		}
		out.Relations = append(out.Relations, x)
	}
	return out, nil
}

// withReads validates the reads and returns the Case with one observation
// per examined read, so that gaps and checks can cite it.
func (in LocalInput) withReads() (Case, error) {
	c := in.Case
	switch {
	case len(in.Reads) > maxLogReads:
		return Case{}, invalid("too many log reads")
	case len(in.Reads) > 0 && in.Logs != LogsRequested:
		return Case{}, invalid("log reads without a request")
	case in.Logs != LogsNotRequested && in.Logs != LogsDisabled && in.Logs != LogsRequested:
		return Case{}, invalid("log access")
	}
	c.Evidence = slices.Clone(c.Evidence)
	seen := map[string]bool{}
	for _, read := range in.Reads {
		switch {
		case !validID(read.ID) || seen[read.ID] || read.Target.PodUID == "" || read.Target.Container == "":
			return Case{}, invalid("log read identity")
		case read.Lines < 0 || read.Recognized < 0 || read.Omitted < 0:
			return Case{}, invalid("log read counts")
		}
		seen[read.ID] = true
		if o, ok := readObservation(read); ok {
			c.Evidence = append(c.Evidence, o)
		}
	}
	return c, c.validate()
}

func readObservation(read LogRead) (Observation, bool) {
	o := Observation{ID: read.ID + ".read", Source: SourceContainerLog, Strength: StrengthObserved,
		CollectedAt: read.CollectedAt, Target: read.Target, Support: []string{read.ID}}
	switch read.Outcome {
	case ReadLines:
		o.Code, o.Detail.Count = CodeLogRead, read.Lines
	case ReadEmpty:
		o.Code = CodeLogEmpty
	default:
		return Observation{}, false
	}
	return o, true
}

type localDiagnosis struct {
	*diagnosis
	in        LocalInput
	kube      int // d.findings[:kube] are the Kubernetes families'
	obs       map[string]Observation
	apps      []int // application findings, by index
	relations []draftRelation
}

type draftRelation struct {
	k, a, statement int
	kind            Relationship
	gap             GapCode
}

// adopt adds an application rule's findings at the tier their run supports.
func (l *localDiagnosis) adopt(r Result) {
	index := map[string]int{}
	for _, f := range r.Findings {
		t, limit := l.placement(f)
		if limit.Code != "" && !slices.ContainsFunc(f.Limits, func(g Gap) bool { return g.Code == limit.Code }) {
			f.Limits = append(slices.Clone(f.Limits), limit)
		}
		index[f.ID] = l.find(t, f)
		l.apps = append(l.apps, index[f.ID])
	}
	for _, a := range r.Recommendations {
		var cited []int
		for _, id := range a.Findings {
			cited = append(cited, index[id])
		}
		l.act(a, cited...)
	}
	for _, g := range r.Gaps {
		l.gap(g)
	}
}

// logObservation is the first application log observation a finding cites.
func (l *localDiagnosis) logObservation(f Finding) (Observation, bool) {
	for _, id := range f.Support {
		if o, ok := l.obs[id]; ok && applicationLog(o) {
			return o, true
		}
	}
	return Observation{}, false
}

// placement ranks an application finding by the run its log observation
// came from, against the latest run the container's status reports. The
// limit of a selected past run (selectedPast) cites the newer run's state.
func (l *localDiagnosis) placement(f Finding) (tier, Gap) {
	o, ok := l.logObservation(f)
	if !ok {
		return tierSupporting, gap(GapRunUnconfirmed)
	}
	cv := l.containerOf(o.Target)
	switch {
	case cv == nil && l.otherPodCurrent(o.Target):
		return tierHistorical, gap(GapReplacedPod)
	case cv == nil:
		return tierSupporting, gap(GapRunUnconfirmed)
	}
	latest := cv.running()
	if latest == nil {
		latest = cv.lastRun()
	}
	switch id := o.Target.Run.ContainerID; {
	case latest == nil || id == "" || latest.Target.Run.ContainerID == "":
		return tierSupporting, gap(GapRunUnconfirmed)
	case id == latest.Target.Run.ContainerID:
		return tierMechanism, Gap{}
	case l.selectedPast(cv, o.Target):
		return tierMechanism, gap(GapPreviousRun, *latest)
	}
	return tierHistorical, gap(GapPreviousRun)
}

// containerOf finds the container a target names in a current or replaced
// pod of the Case, without creating one.
func (l *localDiagnosis) containerOf(t Target) *containerView {
	for _, p := range l.view.pods {
		if p.key != podKey(t) {
			continue
		}
		for _, cv := range p.containers {
			if cv.name == t.Container {
				return cv
			}
		}
	}
	return nil
}

// otherPodCurrent reports a current pod status in the Case for a pod other
// than the one t names: t then concerns an earlier incarnation.
func (l *localDiagnosis) otherPodCurrent(t Target) bool {
	return slices.ContainsFunc(l.view.pods, func(p *podView) bool { return p.current && p.key != podKey(t) })
}

// runOf is the container run a Kubernetes finding is bound to: the first
// cited observation of its container that names a container ID.
func (l *localDiagnosis) runOf(f Finding) (Observation, bool) {
	for _, id := range f.Support {
		if o, ok := l.obs[id]; ok && o.Target.Container == f.Target.Container && o.Target.Run.ContainerID != "" {
			return o, true
		}
	}
	return Observation{}, false
}

func (l *localDiagnosis) drop(match func(draftAction) bool) {
	l.actions = slices.DeleteFunc(l.actions, match)
}

// coverLogChecks reconciles the Kubernetes checks to inspect a run's logs
// with what the reads examined.
func (l *localDiagnosis) coverLogChecks() {
	for i := 0; i < len(l.actions); i++ {
		a := &l.actions[i]
		if a.Code != ActionInspectRunLogs {
			continue
		}
		read, examined := l.examined(a.Recommendation)
		switch {
		case !examined:
		case l.yielded(read):
			l.actions = slices.Delete(l.actions, i, i+1)
			i--
		default:
			o, _ := readObservation(read)
			a.Support = mergeIDs(slices.Clone(a.Support), []string{o.ID})
			a.Limits = append(slices.Clone(a.Limits), gap(GapUnsupported, o))
			noun := "container " + read.Target.Container
			if cv := l.containerOf(read.Target); cv != nil {
				noun = cv.lowerNoun()
			}
			found := " and recognized no failure it can interpret"
			if read.Recognized > 0 {
				found = " and found no failure in it that is shown to matter now"
			}
			a.Summary = "OpsCart examined the " + runPhrase(o) + " log of " + noun +
				found + unexplainedCheck(l.endOf(read.Target), noun)
			if read.Truncated || read.Omitted > 0 {
				a.Summary = "OpsCart examined part of the " + runPhrase(o) + " log of " + noun +
					found + "; read the full log for the error the application reported," +
					" since the application-level cause remains unresolved."
			}
		}
	}
}

// unexplainedCheck is what is left to look at when a run's whole log does
// not say why it ended: how it was started and what its exit code, zero when
// unknown, means to the program itself.
func unexplainedCheck(exitCode int, noun string) string {
	check := ". Compare the command, arguments and environment " + noun + " starts with against the intended ones"
	if exitCode != 0 {
		check += ", and look up what exit code " + itoa(exitCode) + " means in that program"
	}
	return check + ". If neither explains it, the application-level cause remains unresolved until a run logs more, such as at a more detailed log level."
}

// endOf is the exit code Kubernetes reports for the run t, zero when none.
func (l *localDiagnosis) endOf(t Target) int {
	if cv := l.containerOf(t); cv != nil {
		if run := cv.lastRun(); run != nil && run.Detail.ExitCodeKnown && run.Target.Run.ContainerID == t.Run.ContainerID {
			return run.Detail.ExitCode
		}
	}
	return 0
}

// examined returns the read with content that covers a log check: the same
// pod, container and run, by container ID when the check names one and by
// recency otherwise.
func (l *localDiagnosis) examined(a Recommendation) (LogRead, bool) {
	for _, read := range l.in.Reads {
		t := read.Target
		if (read.Outcome != ReadLines && read.Outcome != ReadEmpty) || t.PodUID != a.Target.PodUID ||
			t.Container != a.Target.Container {
			continue
		}
		previous := a.Target.Recency == RecencyPrevious || (a.Target.Recency == RecencyUnknown && a.Command.Previous)
		switch id := a.Target.Run.ContainerID; {
		case id != "" && id == t.Run.ContainerID:
			return read, true
		case id == "" && previous == (t.Recency == RecencyPrevious) && t.Recency != RecencyUnknown:
			return read, true
		}
	}
	return LogRead{}, false
}

// yielded reports a finding that rests on the read: an application finding,
// or a probe finding that cites the probe's request in it.
func (l *localDiagnosis) yielded(read LogRead) bool {
	for _, i := range l.apps {
		if o, ok := l.logObservation(l.findings[i].Finding); ok && slices.Contains(o.Support, read.ID) {
			return true
		}
	}
	return slices.ContainsFunc(l.findings[:l.kube], func(f draftFinding) bool {
		return slices.ContainsFunc(f.Support, func(id string) bool {
			o := l.obs[id]
			return o.Code == CodeProbeRequestLogged && slices.Contains(o.Support, read.ID)
		})
	})
}

// readGaps records each read that was not examined in full, and each
// examined read from which no rule concluded anything.
func (l *localDiagnosis) readGaps() {
	if l.in.Logs == LogsDisabled && slices.ContainsFunc(l.actions, func(a draftAction) bool {
		return a.Code == ActionInspectRunLogs || a.Code == ActionCheckProbeHealth
	}) {
		l.gap(gap(GapLogsDisabled))
	}
	for _, read := range l.in.Reads {
		o, examined := readObservation(read)
		switch {
		case !examined:
			l.gap(Gap{Code: unexaminedGap(read.Outcome)})
			continue
		case read.Truncated || read.Omitted > 0:
			l.gap(gap(GapLogPartial, o))
		}
		if !l.yielded(read) {
			l.gap(gap(GapUnsupported, o))
		}
	}
}

// unexaminedGap is the limitation a read without examined content leaves.
func unexaminedGap(o ReadOutcome) GapCode {
	switch o {
	case ReadDenied:
		return GapLogDenied
	case ReadTimeout:
		return GapLogTimeout
	case ReadUnavailable:
		return GapLogUnavailable
	case ReadUnattributed:
		return GapRunUnconfirmed
	}
	return GapReadFailed
}
