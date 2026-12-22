package investigation

import "strings"

// CodeApplicationFailure is one failure the application reported in its own
// log: an exception, a traceback, a panic or an error record that states a
// failure, reconstructed by structure rather than by a list of known names.
// Detail.Exception is the most relevant underlying exception type, File and
// Line its reported source location, Operation what the application said it
// was attempting, Reason an error code it stated explicitly, Host the host of
// a resource it named, Count how often the same failure was reported, and
// Failure the report's structure. It is the application's statement, never a
// confirmed cause of the Kubernetes state.
const CodeApplicationFailure Code = "application_failure_reported"

// FailureFormat is the runtime or log format a failure report was read as.
type FailureFormat string

const (
	FormatUnknown    FailureFormat = ""
	FormatJVM        FailureFormat = "jvm"
	FormatPython     FailureFormat = "python"
	FormatDotNet     FailureFormat = "dotnet"
	FormatGo         FailureFormat = "go"
	FormatNode       FailureFormat = "node"
	FormatStructured FailureFormat = "structured" // a JSON or key=value record
)

// FailureKind is the shape of a failure report.
type FailureKind string

const (
	KindException   FailureKind = "exception"    // an exception, error type or traceback
	KindPanic       FailureKind = "panic"        // a runtime panic
	KindFatal       FailureKind = "fatal"        // a fatal runtime error
	KindErrorRecord FailureKind = "error_record" // an error-severity record that states a failure
)

// FailurePhase is when the application reported failing.
type FailurePhase string

const (
	PhaseUnknown  FailurePhase = ""
	PhaseStartup  FailurePhase = "startup"  // positive startup evidence: the report says so, or the log shows the application starting and not yet started
	PhaseShutdown FailurePhase = "shutdown" // reported while the application was stopping or cleaning up
)

// FailureDisposition is what the log itself says became of a failure.
type FailureDisposition string

const (
	DispositionNone      FailureDisposition = ""
	DispositionRecovered FailureDisposition = "recovered" // a later record reports the same operation or resource succeeding
	DispositionHandled   FailureDisposition = "handled"   // the report states the failure was expected or ignored
	DispositionSimulated FailureDisposition = "simulated" // the report marks it as a fault drill or injected fault
)

// Condition is the generic condition a failure report states, read from the
// exception type's own words, an explicit error code or a fixed message
// phrase. It names no product.
type Condition string

const (
	ConditionNone            Condition = ""
	ConditionNotFound        Condition = "not_found"
	ConditionMissing         Condition = "missing"
	ConditionUnavailable     Condition = "unavailable"
	ConditionTimedOut        Condition = "timed_out"
	ConditionRefused         Condition = "refused"
	ConditionDenied          Condition = "denied"
	ConditionUnauthenticated Condition = "unauthenticated"
	ConditionInvalid         Condition = "invalid"
	ConditionNullValue       Condition = "null_value"
	ConditionExists          Condition = "already_exists"
	ConditionExhausted       Condition = "exhausted"
)

// FailureDetail is the structure of one application failure report. Empty
// or zero fields are unknown. Subject and Entity are bounded tokens: Subject
// is lower_snake words taken from the exception type's name, Entity the path
// of a resource reference the message named, sanitized like Detail.Path.
type FailureDetail struct {
	Format      FailureFormat
	Kind        FailureKind
	Outer       string // outermost exception type, when it differs from Detail.Exception
	Chain       int    // exceptions explicitly linked in the report
	Phase       FailurePhase
	Condition   Condition
	Subject     string
	Entity      string
	Uncaught    bool // the runtime reported it unhandled
	Warning     bool // logged below error severity only
	Partial     bool // part of the report was cut by a bound or the start of the read
	Disposition FailureDisposition
}

func (f FailureDetail) valid() bool {
	switch f.Format {
	case FormatUnknown, FormatJVM, FormatPython, FormatDotNet, FormatGo, FormatNode, FormatStructured:
	default:
		return false
	}
	switch f.Kind {
	case "", KindException, KindPanic, KindFatal, KindErrorRecord:
	default:
		return false
	}
	switch f.Phase {
	case PhaseUnknown, PhaseStartup, PhaseShutdown:
	default:
		return false
	}
	switch f.Disposition {
	case DispositionNone, DispositionRecovered, DispositionHandled, DispositionSimulated:
	default:
		return false
	}
	switch f.Condition {
	case ConditionNone, ConditionNotFound, ConditionMissing, ConditionUnavailable, ConditionTimedOut,
		ConditionRefused, ConditionDenied, ConditionUnauthenticated, ConditionInvalid, ConditionNullValue,
		ConditionExists, ConditionExhausted:
	default:
		return false
	}
	return f.Chain >= 0 && validToken(f.Outer) && validToken(f.Subject) && validToken(f.Entity) &&
		(f.Entity == "" || (f.Entity[0] == '/' && !strings.ContainsAny(f.Entity, "?#@")))
}

// Application failure findings, actions and gaps.
const (
	// FindingApplicationFailure restates the failure an application reported.
	// It does not establish that the failure caused the Kubernetes state.
	FindingApplicationFailure FindingCode = "application_failure_reported"

	ActionReviewReportedFailure ActionCode = "review_reported_failure"

	// GapMultipleFailures: the log reports more than one independent
	// failure, and its structure does not say which, if any, caused the
	// others.
	GapMultipleFailures GapCode = "multiple_failures_reported"
)

// maxOtherFailures bounds the other failures a finding names.
const maxOtherFailures = 2

// DiagnoseApplicationFailure restates, for each log read, the application
// failure its structure ranks first. Ranking uses only structure: a real
// failure precedes a simulated one; a failure reported while the
// application stopped is never preferred over an earlier one; a startup
// failure precedes runtime failures; an unhandled report precedes a handled
// one; an error precedes a warning; and an earlier report precedes a later
// one. A warning is a candidate only when it reports a startup failure, and
// a failure the log reports recovered, expected or ignored is never one.
// Equally ranked independent failures, and earlier lower-ranked ones, are
// named and recorded as GapMultipleFailures. Frequency never ranks a
// failure.
//
// The finding states the exception type, location, operation and condition
// the application reported, and never what it means for the resource it
// names: a reported missing entity is not shown to be deleted or
// misconfigured. It proposes the targeted check of the failure's family
// (failureCheck), never a remediation. See Case for the contract.
func DiagnoseApplicationFailure(c Case) (Result, bool, error) {
	if err := c.validate(); err != nil {
		return Result{}, false, err
	}
	var reads []string
	byRead := map[string][]Observation{}
	for _, o := range c.Evidence {
		if o.Code != CodeApplicationFailure || o.Source != SourceContainerLog || len(o.Support) == 0 {
			continue
		}
		read := o.Support[0]
		if _, seen := byRead[read]; !seen {
			reads = append(reads, read)
		}
		byRead[read] = append(byRead[read], o)
	}
	var findings []Finding
	var actions []Recommendation
	for _, read := range reads {
		r, ok := rankFailures(byRead[read])
		if !ok {
			continue
		}
		primary := r.primary
		f := Finding{ID: "F" + itoa(len(findings)+1), Code: FindingApplicationFailure, Basis: BasisDirect,
			Strength: primary.Strength, Target: primary.Target, Support: ids(primary),
			Summary: failureSummary(r), Limits: []Gap{gap(GapCauseUnverified)}}
		if others := append(append([]Observation(nil), r.others...), r.earlier...); len(others) > 0 {
			f.Limits = append(f.Limits, gap(GapMultipleFailures, others...))
		}
		findings = append(findings, f)
		actions = append(actions, Recommendation{Kind: ActionNextCheck, Code: ActionReviewReportedFailure,
			Target: primary.Target, Findings: []string{f.ID}, Support: ids(primary), Summary: failureCheck(primary)})
	}
	if len(findings) == 0 {
		return Result{}, false, nil
	}
	return c.conclude(OutcomePartial, findings, actions, nil)
}

// failureRank orders candidates; lower ranks first. The order of the
// fields is the documented ranking.
func failureRank(o Observation) [5]int {
	f := o.Detail.Failure
	flag := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	return [5]int{flag(f.Disposition == DispositionSimulated), flag(f.Phase == PhaseShutdown),
		flag(f.Phase != PhaseStartup), flag(!f.Uncaught), flag(f.Warning)}
}

// ranking is the result of ranking one read's failures: the first-ranked
// failure, the other candidates of the same rank, earlier candidates of a
// lower rank (together at most maxOtherFailures), and how many reports made
// while the application was stopping were not chosen.
type ranking struct {
	primary Observation
	others  []Observation
	earlier []Observation
	cleanup int
}

// rankFailures ranks the failures of one read, in report order.
func rankFailures(obs []Observation) (ranking, bool) {
	var candidates []Observation
	for _, o := range obs {
		f := o.Detail.Failure
		switch {
		case f.Disposition == DispositionRecovered || f.Disposition == DispositionHandled:
			continue // the log says it did not stay a failure
		case f.Warning && f.Phase != PhaseStartup:
			continue // a handled warning is context, not a failure to rank
		}
		candidates = append(candidates, o)
	}
	if len(candidates) == 0 {
		return ranking{}, false
	}
	best := 0
	for i, o := range candidates {
		if rankLess(failureRank(o), failureRank(candidates[best])) {
			best = i // a strictly better rank; ties keep the earlier report
		}
	}
	r := ranking{primary: candidates[best]}
	rank := failureRank(r.primary)
	for i, o := range candidates {
		f := o.Detail.Failure
		named := len(r.others)+len(r.earlier) < maxOtherFailures
		switch {
		case i == best:
		case failureRank(o) == rank && named:
			r.others = append(r.others, o)
		case f.Phase == PhaseShutdown && r.primary.Detail.Failure.Phase != PhaseShutdown:
			r.cleanup++
		case i < best && f.Disposition != DispositionSimulated && named:
			r.earlier = append(r.earlier, o)
		}
	}
	return r, true
}

func rankLess(a, b [5]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// failureSummary states a failure from its structured values only. The
// first sentence is always kept, with simple type names when the qualified
// ones do not fit; each further sentence is added, in order, only while the
// summary stays within its bound.
func failureSummary(r ranking) string {
	o := r.primary
	d, f := o.Detail, o.Detail.Failure
	s := failureHead(o, false)
	if len(s) > maxSummaryLength {
		s = failureHead(o, true)
	}
	var more []string
	if f.Disposition == DispositionSimulated {
		more = append(more, "The report marks it as simulated, from a fault drill or an injected fault, not as an observed failure.")
	}
	if text := conditionSentence(f, f.Format); text != "" {
		more = append(more, text)
	}
	if d.Host != "" || f.Entity != "" {
		more = append(more, "The resource it names is "+d.Host+f.Entity+".")
	}
	if d.Reason != "" {
		more = append(more, "Its error code is "+d.Reason+".")
	}
	if f.Partial {
		more = append(more, "Part of the report was outside the log read or over a bound, so an earlier or deeper exception may not be shown.")
	}
	if d.Count > 1 {
		more = append(more, "The same failure was reported "+countText(d.Count)+" times.")
	}
	if len(r.others) > 0 {
		more = append(more, "It also reported "+failureNames(r.others)+"; the log does not show whether one caused another.")
	}
	if len(r.earlier) > 0 {
		more = append(more, "Earlier, it also reported "+failureNames(r.earlier)+"; the log does not show whether that is related.")
	}
	if r.cleanup > 0 {
		verb := " are"
		if r.cleanup == 1 {
			verb = " is"
		}
		more = append(more, plural(r.cleanup, "later failure", "later failures")+
			" reported while the application was stopping"+verb+" not treated as the initiating failure.")
	}
	for _, m := range more {
		if len(s)+1+len(m) <= maxSummaryLength {
			s += " " + m
		}
	}
	return s
}

// failureHead is a summary's first sentence: who reported what, where.
func failureHead(o Observation, short bool) string {
	d, f := o.Detail, o.Detail.Failure
	name := func(t string) string {
		if short {
			return simpleType(t)
		}
		return t
	}
	s := failureSubject(o.Target) + " reported " + failureNoun(f)
	if verb, object := operationWords(d.Operation); verb != "" {
		s += " while " + gerund(verb)
		if object != "" {
			s += " " + words(object)
		}
	}
	if d.Exception != "" {
		s += ": " + name(d.Exception)
	}
	if d.File != "" {
		s += " at " + d.File
		if d.Line > 0 {
			s += " line " + itoa(d.Line)
		}
	}
	if f.Outer != "" {
		s += ", reported inside " + simpleType(f.Outer)
	}
	return s + "."
}

// failureNames names other failures in a sentence: an exception by its
// type, an error record by what it failed to do.
func failureNames(obs []Observation) string {
	var names []string
	for _, x := range obs {
		d := x.Detail
		verb, object := operationWords(d.Operation)
		switch {
		case d.Exception != "":
			names = append(names, simpleType(d.Exception))
		case verb != "":
			names = append(names, strings.TrimSpace("a failure to "+verb+" "+words(object)))
		case d.Failure.Kind == KindPanic:
			names = append(names, "a runtime panic")
		case d.Failure.Kind == KindFatal:
			names = append(names, "a fatal runtime error")
		default:
			names = append(names, "an error")
		}
	}
	return strings.Join(names, " and ")
}

// failureCheck is the next check for a reported failure, chosen by the
// generic failure family its structure states and filled with the
// operation, resource, dependency, code location and error code the
// application reported. The log was already examined, so it never asks for
// that log again; it says what to compare, identify or inspect, and asserts
// nothing about the resource: a reported missing entity is not shown to be
// missing.
func failureCheck(o Observation) string {
	d, f := o.Detail, o.Detail.Failure
	where, during, code := "", "", ""
	if d.File != "" {
		where = " at " + d.File
		if d.Line > 0 {
			where += " line " + itoa(d.Line)
		}
	}
	if verb, object := operationWords(d.Operation); verb != "" {
		during = " while " + strings.TrimSpace(gerund(verb)+" "+words(object))
	}
	if d.Reason != "" {
		code = " (error code " + d.Reason + ")"
	}
	named := d.Host + f.Entity
	thing := words(f.Subject)
	dependency := named
	if dependency == "" {
		dependency = d.Dependency
	}
	or := func(s, fallback string) string {
		if s != "" {
			return s
		}
		return fallback
	}
	none := "null"
	if f.Format == FormatPython {
		none = "None"
	}
	var s string
	switch {
	case f.Disposition == DispositionSimulated:
		s = "Confirm whether a fault drill or fault injection was running when the application reported " + failureName(o) + during +
			"; treat it as simulated until the same failure appears without one."
	case (f.Condition == ConditionNotFound || f.Condition == ConditionUnavailable) && d.Host != "" &&
		(d.Reason == "ENOTFOUND" || d.Reason == "EAI_AGAIN"):
		s = "Verify that " + d.Host + " resolves from the pod, and compare it with the host name configured for the intended environment" + during + "."
	case (f.Condition == ConditionNotFound || f.Condition == ConditionMissing) && named != "":
		s = "Compare the " + or(thing, "resource") + " the application names, " + named +
			", and its parent scope with the resources deployed in the intended environment and the configuration the application uses."
	case f.Condition == ConditionNotFound || f.Condition == ConditionMissing:
		s = "Identify which " + or(thing, "resource or setting") + " the application could not find" + during + where + code +
			", and compare it with the configuration for the intended environment."
	case f.Condition == ConditionUnauthenticated:
		s = "Identify the credential the application uses" + or(prefixed(" for ", dependency), during) + where +
			" and inspect the identity provider's rejection reason" + code + "."
	case f.Condition == ConditionDenied:
		s = "Identify the identity the application uses" + or(prefixed(" for ", dependency), during) +
			" and check which permission " + or(named, "the resource") + " denies it" + code + "."
	case f.Condition == ConditionRefused:
		s = "Verify that " + or(dependency, "the dependency the application connects to") +
			" is accepting connections on the host and port the application is configured to use" + during + "."
	case f.Condition == ConditionTimedOut:
		s = "Check whether " + or(dependency, "the dependency the application calls") +
			" is reachable from the pod and answers within the application's timeout" + during + code + "."
	case f.Condition == ConditionUnavailable:
		s = "Check the availability of " + or(dependency, "the "+or(thing, "dependency")+" the application reports unavailable") +
			" from the pod" + during + code + ", then the configuration the application uses for it."
	case f.Condition == ConditionInvalid:
		s = "Find where the " + or(thing, "value or setting") + " the application reports as invalid" + during + where +
			" is set, and compare it with what that operation expects" + code + "."
	case f.Condition == ConditionExists:
		s = "Check what else creates the " + or(thing, "resource") + " the application reports as already existing" +
			prefixed(", ", named) + during + code + "."
	case f.Condition == ConditionExhausted:
		s = "Compare the use of the " + or(thing, "resource or limit") + " the application reports exhausted" + during +
			" with its quota or limit" + code + "."
	case f.Condition == ConditionNullValue && where != "":
		s = "Inspect how the value used" + where + " is populated, and handle a missing (" + none + ") value before that operation" + during + "."
	case f.Condition == ConditionNullValue:
		s = "Find which value the application received as " + none + during + ", and handle a missing value before it is used."
	default:
		s = "Inspect the code" + where + during + " for the condition that raises " + failureName(o) + code +
			"; the report does not say why it failed."
	}
	if len(s) > maxSummaryLength {
		s = "Inspect the reported " + failureName(o) + where + " and the operation it interrupted" + code + "."
	}
	return s
}

// prefixed is prefix+s, or "" when s is empty.
func prefixed(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}

func failureSubject(t Target) string {
	s := "Container " + t.Container
	if t.Container == "" {
		s = "A container"
	}
	switch t.Recency {
	case RecencyCurrent:
		s += " (current run)"
	case RecencyPrevious:
		s += " (previous run)"
	}
	return s
}

func failureNoun(f FailureDetail) string {
	switch {
	case f.Disposition == DispositionSimulated:
		return "a simulated failure"
	case f.Phase == PhaseStartup:
		return "an application startup failure"
	case f.Kind == KindPanic:
		return "a runtime panic"
	case f.Kind == KindFatal:
		return "a fatal runtime error"
	case f.Uncaught:
		return "an unhandled exception"
	case f.Kind == KindErrorRecord:
		return "an error"
	}
	return "an application failure"
}

// failureName is the shortest name of a failure: its exception type, else
// its kind.
func failureName(o Observation) string {
	if o.Detail.Exception != "" {
		return simpleType(o.Detail.Exception)
	}
	switch o.Detail.Failure.Kind {
	case KindPanic:
		return "panic"
	case KindFatal:
		return "fatal error"
	}
	return "error"
}

// simpleType drops a type's package or namespace.
func simpleType(t string) string {
	if i := strings.LastIndexAny(t, ".+"); i >= 0 && i < len(t)-1 {
		return t[i+1:]
	}
	return t
}

// operationWords splits an operation label such as initialize_EntityClient
// or initialize_connection_pool into its verb and object.
func operationWords(op string) (verb, object string) {
	verb, object, _ = strings.Cut(op, "_")
	return verb, object
}

func gerund(verb string) string {
	if strings.HasSuffix(verb, "e") && !strings.HasSuffix(verb, "ee") {
		return verb[:len(verb)-1] + "ing"
	}
	return verb + "ing"
}

func words(snake string) string { return strings.ReplaceAll(snake, "_", " ") }

// conditionSentence restates the reported condition. With a subject from
// the exception type it says what the application reports; otherwise only
// what the message reports, without naming anything.
func conditionSentence(f FailureDetail, format FailureFormat) string {
	subject := words(f.Subject)
	about := func(named, unnamed string) string {
		if subject != "" {
			return "The application reports that the " + subject + " " + named + "."
		}
		return "The exception message reports that " + unnamed + "."
	}
	switch f.Condition {
	case ConditionNotFound:
		return about("could not be found", "something it requires could not be found")
	case ConditionMissing:
		return about("is missing", "something it requires is missing")
	case ConditionUnavailable:
		return about("is unavailable", "something it requires is unavailable")
	case ConditionTimedOut:
		return about("timed out", "an operation timed out")
	case ConditionRefused:
		return about("refused the connection", "a connection was refused")
	case ConditionDenied:
		return about("denied access", "access was denied")
	case ConditionUnauthenticated:
		return about("rejected authentication", "authentication failed")
	case ConditionInvalid:
		return about("is invalid", "a value or setting is invalid")
	case ConditionExists:
		return about("already exists", "something it creates already exists")
	case ConditionExhausted:
		return about("is exhausted", "a resource or limit is exhausted")
	case ConditionNullValue:
		if format == FormatPython {
			return "The exception message reports that a None value was used where a value was required."
		}
		return "The exception message reports that a null value was used where a value was required."
	}
	return ""
}

func runText(r Recency) string {
	switch r {
	case RecencyCurrent:
		return "current run's "
	case RecencyPrevious:
		return "previous run's "
	}
	return ""
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
