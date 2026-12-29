package investigation

import (
	"strings"
	"time"
)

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
	PhaseStartup  FailurePhase = "startup"  // the report says so, or the log shows the application starting and Kubernetes that this run had not completed startup
	PhaseRunning  FailurePhase = "running"  // the run had completed startup or served work before it
	PhaseShutdown FailurePhase = "shutdown" // reported while the application was stopping or cleaning up
)

// FailureDisposition is what the log itself says became of a failure.
type FailureDisposition string

const (
	DispositionNone      FailureDisposition = ""
	DispositionRecovered FailureDisposition = "recovered" // a later record reports the same operation on the same endpoint and instance succeeding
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
	ConditionExpired         Condition = "expired"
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
	Vague       bool   // an error record that names neither an operation nor a known condition
	Named       string // the first resource, setting or file the reported reason names
	// Unlabelled: no record marks it as an error. It is the last output of a
	// run that Kubernetes reports as failed, and states a problem.
	Unlabelled bool
	Continued  bool // the application reported ordinary work after it
	// Inner is the exception type the reported one was raised after or from,
	// when that one carries no reason of its own or was only being handled.
	Inner string
	// Unmarked: its record carries no level, and the run it was read from had
	// not failed on its own.
	Unmarked bool
	// Repeated: an operation that no record marks as an error failed again and
	// again in the lines read, and none of them reports it working afterwards.
	Repeated bool
	// LastAt is when it was last reported in the lines read; EvidenceAt of the
	// observation is the first time.
	LastAt time.Time
	// Terminal: a record says that it ended the application or kept it from starting.
	Terminal bool
	// Blocked: its report shows work waiting for a resource it could not get.
	Blocked bool
	// Contradicted: a later record reports the same request accepted.
	Contradicted bool
	// Recovery is what the lines read show after its last report.
	Recovery RecoveryState
	// Open: no later record read could report it working.
	Open bool
	// Lookup is how the report shows that Detail.Key is an environment variable.
	Lookup KeyLookup

	FailureText `json:"-"`
}

// FailureText holds an application's own words. It exists only in memory:
// serializing a FailureDetail drops it, and nothing else. No rule chooses,
// ranks or relates a finding by it; only the wording of a check may differ
// for a diagnosis made from a decoded observation.
type FailureText struct {
	Reported ReportedReason
	// Statement is what Reported asserts, when its sentence can be read.
	Statement Statement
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
	case PhaseUnknown, PhaseStartup, PhaseRunning, PhaseShutdown:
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
		ConditionExists, ConditionExhausted, ConditionExpired:
	default:
		return false
	}
	switch f.Recovery {
	case "", RecoveryRecovered, RecoveryUnresolved, RecoveryUnknown:
	default:
		return false
	}
	return f.Chain >= 0 && f.Lookup.valid() && f.Reported.valid() && f.Statement.valid() && (f.Statement == Statement{} || f.Reported.State == ReasonStated) && validToken(f.Named) && validToken(f.Outer) && validToken(f.Inner) && validToken(f.Subject) && validToken(f.Entity) &&
		(f.Entity == "" || (f.Entity[0] == '/' && !strings.ContainsAny(f.Entity, "?#@")))
}

// Application failure findings, actions and gaps.
const (
	// FindingApplicationFailure restates the failure an application reported.
	// It does not establish that the failure caused the Kubernetes state.
	FindingApplicationFailure FindingCode = "application_failure_reported"

	// FindingFailuresUnseparated restates several failures of which the
	// evidence does not show one to be the primary one.
	FindingFailuresUnseparated FindingCode = "application_failures_unseparated"

	// FindingFailureConflicting restates a failure that the log also reports
	// succeeding. It is a limit of the evidence, not a failure.
	FindingFailureConflicting FindingCode = "application_failure_conflicting"

	ActionReviewReportedFailure ActionCode = "review_reported_failure"

	// GapMultipleFailures: the log reports more than one independent
	// failure, and its structure does not say which, if any, caused the
	// others.
	GapMultipleFailures GapCode = "multiple_failures_reported"
)

// DiagnoseApplicationFailure restates, for each log read, the application
// failure its selection leads with (SelectFailure), or that several stand and
// none leads, or that the log contradicts itself about one. One that cites only
// a simulated failure or one of the shutdown restates it as such, and one that
// cites nothing yields nothing.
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
		sel := c.selection(read, byRead[read])
		cited := sel.observations(byRead[read])
		if len(cited) == 0 {
			continue
		}
		primary := cited[0]
		f := Finding{ID: "F" + itoa(len(findings)+1), Code: FindingApplicationFailure, Basis: BasisDirect,
			Strength: primary.Strength, Target: primary.Target, Support: ids(primary), Limits: []Gap{gap(GapCauseUnverified)}}
		check := Recommendation{Kind: ActionNextCheck, Code: ActionReviewReportedFailure, Target: primary.Target,
			Findings: []string{f.ID}, Support: ids(primary)}
		switch {
		case sel.Result == SelectionAmbiguous:
			f.Code, f.Support, f.Strength = FindingFailuresUnseparated, ids(cited...), weakest(cited...)
			f.Limits = append(f.Limits, gap(GapMultipleFailures, cited...))
			f.Summary, check.Summary = unseparatedSummary(sel, cited), unseparatedCheck(cited)
			check.Support = f.Support
		case sel.Reason == ReasonContradicted:
			f.Code, f.Support = FindingFailureConflicting, ids(cited...)
			f.Limits = append(f.Limits, gap(GapConflict, cited...))
			f.Summary, check.Summary = conflictSummary(cited), conflictCheck(primary)
			check.Support = f.Support
		default:
			if len(cited) > 1 {
				f.Limits = append(f.Limits, gap(GapMultipleFailures, cited[1:]...))
			}
			cleanup := sel.Cleanup
			if primary.Detail.Failure.Phase == PhaseShutdown {
				cleanup = 0 // it is one of them
			}
			f.Summary, check.Summary = failureSummary(ranking{primary, cited[1:], cleanup}), failureCheck(primary)
			explainEnvironment(&f, &check, primary, c.Evidence)
		}
		findings, actions = append(findings, f), append(actions, check)
	}
	if len(findings) == 0 {
		return Result{}, false, nil
	}
	return c.conclude(outcomeOf(findings, actions, nil), findings, actions, nil)
}

// ranking is what one finding says of a read: the failure that leads, others
// that stood, and how many reported while the application stopped.
type ranking struct {
	primary Observation
	others  []Observation
	cleanup int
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
	if f.Blocked {
		more = append(more, "The report shows work waiting for it.")
	}
	if d.Reason != "" {
		more = append(more, "Its error code is "+d.Reason+".")
	}
	if f.Partial {
		more = append(more, "Part of the report was outside the log read or over a bound, so an earlier or deeper exception may not be shown.")
	}
	if d.Count > 1 {
		more = append(more, "The same failure was reported "+countText(d.Count)+" times"+between(o)+".")
	}
	if f.Repeated {
		more = append(more, "No later line read reports it working; failures outside the lines read are not counted.")
	}
	if text := recoverySentence(f); text != "" {
		more = append(more, text)
	}
	if len(r.others) > 0 {
		more = append(more, "It also reported "+failureNames(r.others)+"; the log does not show whether one caused another.")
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

// between is when a failure was first and last reported in the lines read.
func between(o Observation) string {
	first, last := o.EvidenceAt, o.Detail.Failure.LastAt
	if first.IsZero() || !last.After(first) {
		return ""
	}
	return " in the lines read, from " + first.UTC().Format("15:04:05") + " to " + last.UTC().Format("15:04:05") + " UTC"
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
	if f.Inner != "" {
		s += ", raised after " + simpleType(f.Inner)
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
	case f.Repeated:
		return "a repeated failure"
	case f.Unmarked:
		return "a failure"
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
	switch verb {
	case "run", "get", "stop", "commit", "submit":
		return verb + verb[len(verb)-1:] + "ing"
	}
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
	case ConditionExpired:
		return about("has expired", "something it uses has expired")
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
