package investigation

import "strings"

// Assertion is the kind of assertion a reported reason makes, read from its
// sentence structure. It names no product and implies no cause.
type Assertion string

const (
	AssertNone Assertion = ""
	// AssertState: Subject is in a state that stops the application, as in
	// "the period is locked". State holds its words.
	AssertState Assertion = "state"
	// AssertRequires: Subject requires, supports or must be something,
	// which State says with its verb, and Other was found instead, when the
	// reason says so.
	AssertRequires Assertion = "requires"
	// AssertDiffers: Subject stands in the relation named by State ("is behind",
	// "does not match") to Other.
	AssertDiffers Assertion = "differs"
	// AssertHeld: Subject is held, locked or in use, by Other when named.
	AssertHeld Assertion = "held"
	// AssertInUse: Subject is an address or port already in use.
	AssertInUse Assertion = "in_use"
	// AssertRejected: Subject is not allowed or not supported, by or for
	// Other when named.
	AssertRejected Assertion = "rejected"
	// AssertDenied: Subject may not do State, on Other when named.
	AssertDenied Assertion = "denied"
	// AssertLogin: the login of Subject was rejected.
	AssertLogin Assertion = "login"
	// AssertAbsent: Subject was not found; AssertUnset: Subject, a
	// setting or an input, was not provided.
	AssertAbsent Assertion = "absent"
	AssertUnset  Assertion = "unset"
	// AssertExhausted: Subject is used up.
	AssertExhausted Assertion = "exhausted"
	// AssertContent: the file Subject cannot be used as it is, at the
	// line State when known.
	AssertContent Assertion = "content"
	// Conditions between the application and what it talks to. Their Subject
	// is a fixed label: the reason names the condition, not a thing.
	AssertDeadlock    Assertion = "deadlock"
	AssertUntrusted   Assertion = "untrusted"
	AssertThrottled   Assertion = "throttled"
	AssertUnreachable Assertion = "unreachable"
	AssertClock       Assertion = "clock"
	// AssertExecutable: the operating system cannot run the file Subject.
	AssertExecutable Assertion = "executable"
	// AssertConflict: the reason sets two facts, Subject and Other, against
	// each other. AssertFact: it is about the record or setting Subject;
	// State is the clause that says what, when it can be repeated.
	AssertConflict Assertion = "conflict"
	AssertFact     Assertion = "fact"
)

// MaxPhrase bounds one phrase of a Statement.
const MaxPhrase = 80

// Statement is what a reported reason asserts about one thing: the parts a
// next check needs, as short phrases of the already sanitized reason. Like
// the reason it is the application's claim, exists only in the request that
// read the log, and is excluded from serialized observations.
type Statement struct {
	Asserts               Assertion
	Subject, State, Other string
}

func (s Statement) valid() bool {
	switch s.Asserts {
	case AssertNone:
		return s == Statement{}
	case AssertState, AssertDenied, AssertRequires, AssertDiffers:
		if s.State == "" {
			return false
		}
	case AssertConflict:
		if s.Other == "" {
			return false
		}
	case AssertExecutable, AssertFact, AssertHeld, AssertInUse, AssertRejected, AssertLogin, AssertAbsent, AssertUnset,
		AssertExhausted, AssertContent, AssertDeadlock, AssertUntrusted, AssertThrottled, AssertUnreachable, AssertClock:
	default:
		return false
	}
	for _, p := range []string{s.Subject, s.State, s.Other} {
		if p != "" && !validReasonText(p, MaxPhrase) {
			return false
		}
	}
	return s.Subject != ""
}

// statementCheck is the check that settles what a statement leaves open:
// whether the reported state still holds, which of two sides is wrong, who
// holds what the application waits for. Every claim is attributed to the
// application, and no owner, value or remedy is supplied. It is empty when
// there is no statement. peer is the dependency the report names, if any.
func statementCheck(s Statement, peer string) string {
	if peer == "" {
		peer = "the peer the application connects to"
	}
	what := withArticle(s.Subject)
	const settle = " Find out which one is not as intended before changing either."
	switch s.Asserts {
	case AssertState:
		if !passing(s.State) {
			return "Check the current state of " + what + ", which the application reports as " + s.State + ", and what that state depends on." +
				" If it is, that state has to change before a new run can succeed; if not, the application saw an older state."
		}
		return "Check whether " + what + " is still " + s.State + ", as the application reports. If so, find out what ends that state; " +
			"if not, find out why the application still sees it."
	case AssertRequires:
		if s.Other == "" {
			return "Check whether what the application reports as required is in place: " + s.Subject + " " + s.State +
				". If it is not, that is what a new run needs; if it is, check which configuration or input this run received."
		}
		return "Compare the requirement the application reports, " + s.Subject + " " + s.State + ", with what it found: " + s.Other + "." + settle
	case AssertDiffers:
		return "Compare " + what + " with " + withArticle(s.Other) + ": the application reports that the first " + s.State + " the second." + settle
	case AssertHeld:
		if s.Other != "" {
			return "Check whether " + s.Other + " still holds " + what + " and is still running. If it is gone, find out when its hold is released."
		}
		return "Find out which process or session holds " + what + " and whether it is still making progress."
	case AssertInUse:
		return "Find out what is already using " + what + ": another process or container of this pod, or a second start of the application itself."
	case AssertRejected:
		return "Find where " + what + " comes from, and compare it with what is allowed" + prefixed(" for ", s.Other) + "; the application reports that it is not."
	case AssertDenied:
		return "Check whether " + what + " is granted " + s.State + prefixed(" on ", s.Other) + ". If it is not, that permission is what is missing; if it is, " +
			"check which identity the application really used. The report shows the denial, not which policy decides it."
	case AssertLogin:
		return "Check that the login for " + what + " is enabled and that the credential the application presents is the one currently accepted for it; " +
			"the report does not tell these apart."
	case AssertAbsent:
		return "Check whether " + what + " exists where the application looks for it, and compare that name with the one intended for this environment." +
			" If it exists under that name, check which location or account the application searches; if not, find what should have provided it."
	case AssertUnset:
		return "Check whether " + what + " is provided to this container, and under exactly that name, through its environment, mounted configuration or arguments." +
			" If it is, compare when it was added with when this run started."
	case AssertExhausted:
		return "Compare the current use of " + what + " with its limit, and find out what is using it." +
			" If it is at the limit, see whether that use is expected; if not, the application is held to another limit."
	case AssertContent:
		return "Check the content of " + s.Subject + prefixed(" at ", s.State) + ", which the application reports it cannot use, and where that file is supplied from."
	case AssertDeadlock:
		return "Find which other transaction competed for the same locks at that time, and whether the conflict happened once or repeats."
	case AssertUntrusted:
		return "Compare the issuer of the certificate that " + peer + " presents with the certificate authorities this container trusts."
	case AssertThrottled:
		return "Compare the rate of the application's requests to " + peer + " with the limit it is given, and check whether other instances share that limit."
	case AssertUnreachable:
		return "Test the path from the pod to " + peer + ": name resolution, route and port, including any network policy or proxy between them."
	case AssertClock:
		return "Compare the clock of the node that runs this pod with the clock of " + peer + "; the application reports that their times disagree."
	case AssertExecutable:
		return "Compare the processor architecture " + s.Subject + " was built for with that of the node this pod runs on. " +
			"If they match, check that the file is complete or, for a script, that its first line names an interpreter the image has."
	case AssertConflict:
		return "Look up both values the application sets against each other: " + s.Subject + "; " + s.Other +
			". The one that differs from its own source is wrong; if neither does, the two sources disagree, and that is what to settle."
	case AssertFact:
		check := "Look up " + withArticle(s.Subject) + " where the application gets it from, and compare it with "
		if s.State != "" && s.State != s.Subject {
			check += "what the application reports: " + s.State
		} else {
			check += "the reason the application gave"
		}
		return check + ". If they agree, " + withArticle(s.Subject) + " itself is not as the application needs it; if they differ, the application reads another or an older copy."
	}
	return ""
}

// passing reports a state that can end without a change to the application:
// one that was not reached yet, or one of the plain words for stopped,
// closed or occupied.
func passing(state string) bool {
	first, _, _ := strings.Cut(state, " ")
	switch first {
	case "not", "in", "under", "closed", "locked", "suspended", "paused", "frozen", "archived", "disabled", "stale", "blocked",
		"halted", "stopped", "quarantined", "restricted", "disconnected", "full", "empty", "offline", "down", "busy", "pending",
		"inactive", "read-only", "draft", "turned", "switched", "taken":
		return true
	}
	return strings.HasSuffix(first, "ing") // draining, restarting
}

// recoveredStatement is the observable end of what a statement reports.
func recoveredStatement(s Statement) string {
	switch s.Asserts {
	case AssertState:
		return "a new run no longer reports " + s.Subject + " as " + s.State
	case AssertRequires:
		return "a new run no longer reports that " + s.Subject + " " + s.State
	case AssertDiffers:
		return "a new run no longer reports that " + s.Subject + " " + s.State + " " + s.Other
	case AssertHeld:
		return "a new run obtains " + withArticle(s.Subject)
	case AssertInUse:
		return "the application listens on " + withArticle(s.Subject)
	case AssertRejected:
		return "a new run accepts " + withArticle(s.Subject)
	case AssertDenied:
		return "a new run is no longer denied " + s.State + prefixed(" on ", s.Other)
	case AssertLogin:
		return "the application logs in as " + s.Subject
	case AssertAbsent:
		return "a new run finds " + withArticle(s.Subject)
	case AssertUnset:
		return "a new run no longer reports " + s.Subject + " as missing"
	case AssertExhausted:
		return "a new run no longer reports " + s.Subject + " as exhausted"
	case AssertContent:
		return "a new run loads " + s.Subject
	case AssertDeadlock:
		return "a new run completes the work that was deadlocked"
	case AssertUntrusted:
		return "a new run accepts the peer's certificate"
	case AssertThrottled:
		return "requests are no longer throttled"
	case AssertUnreachable:
		return "a new run reaches the peer"
	case AssertClock:
		return "the application no longer reports a time difference"
	case AssertExecutable:
		return "the container runtime starts " + s.Subject
	case AssertConflict:
		return "a new run no longer reports that " + s.Subject + " while " + s.Other
	case AssertFact:
		return "a new run accepts " + withArticle(s.Subject)
	}
	return "a new run no longer reports the failure"
}

// withArticle prefixes "the" to plain words; a phrase that holds a name or
// a number, as "berth N7", stands on its own.
func withArticle(s string) string {
	if strings.ContainsAny(s, "0123456789-_./:ABCDEFGHIJKLMNOPQRSTUVWXYZ[") {
		return s
	}
	return "the " + s
}
