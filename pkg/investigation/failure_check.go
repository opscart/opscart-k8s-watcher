package investigation

import (
	"slices"
	"strings"
)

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
	or := func(s, fallback string) string {
		if s != "" {
			return s
		}
		return fallback
	}
	named := d.Host + f.Entity
	thing := words(f.Subject)
	dependency := named
	if dependency == "" {
		dependency = d.Dependency
	}
	if dependency == "" && f.Condition == ConditionTimedOut && strings.Contains(f.Named, ".") && !strings.ContainsAny(f.Named, "/_:") {
		dependency = f.Named // the reason names the peer without an address
	}
	about := "" // the record or setting the reason names in its own words
	if f.Statement.Asserts == AssertFact {
		about = f.Statement.Subject
	}
	none := "null"
	if f.Format == FormatPython {
		none = "None"
	}
	s := ""
	if statementDecides(o) {
		st := f.Statement
		if st.State == strings.TrimRight(f.Reported.Text, ".") {
			st.State = "" // shown as the reported reason already
		}
		if s = statementCheck(st, or(d.Host, d.Dependency)); s != "" && where != "" {
			s += " Reported as " + failureName(o) + where + "."
		}
	}
	switch {
	case s != "":
	case f.Disposition == DispositionSimulated:
		s = "Confirm whether a fault drill or fault injection was running when the application reported " + failureName(o) + during +
			"; treat it as simulated until the same failure appears without one."
	case (f.Condition == ConditionNotFound || f.Condition == ConditionUnavailable) && d.Host != "" &&
		(d.Reason == "ENOTFOUND" || d.Reason == "EAI_AGAIN"):
		s = "Verify that " + d.Host + " resolves from the pod, and compare it with the host name configured for the intended environment" + during + "."
	case (f.Condition == ConditionNotFound || f.Condition == ConditionMissing) && named != "":
		s = "Compare the " + or(thing, "resource") + " the application names, " + named +
			", and its parent scope with the resources deployed in the intended environment and the configuration the application uses."
	case f.Blocked && named == "":
		// What is waited for is shared out inside the process, so whether a
		// dependency answers does not settle it.
		_, awaited := operationWords(d.Operation)
		s = "Find out what holds each " + or(thing, or(words(awaited), "resource")) +
			" while other work waits for one: compare the size of its pool or limit with the work in progress, then check how long that work keeps it."
	case f.Condition == ConditionNotFound && sharedLibrary(f.Named):
		s = "Check whether the container image includes " + f.Named + " for its architecture, in a directory its loader searches, and which package was expected to install it."
	case (f.Condition == ConditionNotFound || f.Condition == ConditionMissing) && f.Named != "":
		s = "Compare " + f.Named + ", which the application's report names" + during + where + code +
			", with the resources and configuration of the intended environment."
	case f.Condition == ConditionNotFound || f.Condition == ConditionMissing:
		s = "Identify which " + or(thing, "resource or setting") + " the application could not find" + during + where + code +
			", and compare it with the configuration for the intended environment."
	case outOfMemory(f):
		s = "Compare the memory limit the application's own runtime reports" + where + " with the memory limit of the container. If the runtime's is well below it, " +
			"that setting ends the run; if not, find out which input or work" + during + " needs more memory than usual."
	case readOnlyVolume(f):
		s = "Check how the volume that holds " + f.Named + " is mounted in this container. If the mount is declared read-only, the application needs a writable path; " +
			"if it is not, check the volume and its node for the error that made it read-only."
	case f.Condition == ConditionExhausted && strings.HasPrefix(f.Named, "/"):
		s = "Compare the used and free space, and inodes, of the volume that holds " + f.Named + ", and find out what is filling it" + code + "."
	case f.Condition == ConditionInvalid && f.Named == "" && where != "" && f.Reported.State == ReasonAbsent:
		s = unfamiliarCheck(o, during, where, code)
	case f.Condition == ConditionExpired:
		s = "Confirm with its issuer that the " + or(thing, "credential or period") + " the application uses" + or(prefixed(" for ", d.Host), during) +
			" has expired" + code + ", and find out where the application obtains it before planning a renewal."
	case f.Condition == ConditionUnauthenticated:
		s = "Identify the credential the application uses" + or(prefixed(" for ", dependency), during) + where +
			" and inspect the identity provider's rejection reason" + code + "."
	case f.Condition == ConditionDenied:
		s = "Identify the identity the application uses" + or(prefixed(" for ", dependency), during) +
			" and check which permission " + or(or(named, about), "the resource") + " denies it" + code + "."
	case f.Condition == ConditionRefused:
		s = "Verify that " + or(dependency, "the dependency the application connects to") +
			" is accepting connections on the host and port the application is configured to use" + during + "."
	case f.Condition == ConditionTimedOut:
		s = "Check whether " + or(dependency, "the dependency the application calls") +
			" is reachable from the pod and answers within the application's timeout" + during + code + "."
	case f.Condition == ConditionUnavailable:
		s = "Check the availability of " + or(dependency, "the "+or(thing, "dependency")+" the application reports unavailable") +
			" from the pod" + during + code + ", then the configuration the application uses for it."
	case f.Condition == ConditionInvalid && f.Named != "":
		s = "Find where " + f.Named + ", which the application's report names, is set, and compare it with what the application expects" + during + where + code + "."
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
		s = unfamiliarCheck(o, during, where, code)
	}
	if more := settles(o); more != "" && f.Disposition != DispositionSimulated && !statementDecides(o) && len(s)+len(more) < maxSummaryLength {
		s += more
	}
	if len(s) > maxSummaryLength {
		s = "Inspect the reported " + failureName(o) + where + " and the operation it interrupted" + code + "."
	}
	return s
}

// statementDecides reports whether the reason's own statement says more
// about what to check than its condition does. The two must be about the
// same kind of problem: a policy that is not found while access is denied
// is not a missing resource. A named peer, an expiry and a missing value
// have a dedicated check.
func statementDecides(o Observation) bool {
	f, named := o.Detail.Failure, o.Detail.Host+o.Detail.Failure.Entity
	st := f.Statement
	if st.Asserts == AssertNone || f.Disposition == DispositionSimulated || readOnlyVolume(f) {
		return false
	}
	is := func(kinds ...Assertion) bool { return slices.Contains(kinds, st.Asserts) }
	switch f.Condition {
	case ConditionNone:
		return true
	case ConditionExpired, ConditionNullValue, ConditionRefused:
		return false
	}
	if is(AssertExecutable, AssertDeadlock, AssertUntrusted, AssertThrottled, AssertUnreachable, AssertClock) {
		return true
	}
	switch f.Condition {
	case ConditionNotFound, ConditionMissing:
		if is(AssertFact) {
			return named == "" && f.Named == ""
		}
		specific := strings.ContainsAny(st.Subject, " _-./0123456789") // more than "the host" or "Method"
		return named == "" && !sharedLibrary(f.Named) && is(AssertAbsent, AssertUnset, AssertState) && specific &&
			(f.Named == "" || strings.Contains(st.Subject, f.Named))
	case ConditionInvalid:
		return is(AssertRequires, AssertDiffers, AssertConflict, AssertRejected, AssertContent, AssertUnset, AssertState)
	case ConditionDenied:
		return is(AssertDenied, AssertRejected, AssertState)
	case ConditionUnauthenticated:
		return is(AssertLogin, AssertState)
	case ConditionTimedOut:
		return is(AssertHeld)
	case ConditionUnavailable:
		return named == "" && is(AssertState, AssertConflict)
	case ConditionExhausted:
		return is(AssertExhausted, AssertDiffers, AssertConflict) && !outOfMemory(f) && !strings.HasPrefix(f.Named, "/")
	}
	return false
}

// settles says what each outcome of the check for a condition means, where
// the check names what to look at.
func settles(o Observation) string {
	d, f := o.Detail, o.Detail.Failure
	peer := d.Host+f.Entity+d.Dependency != "" || strings.Contains(f.Named, ".")
	switch f.Condition {
	case ConditionNotFound, ConditionMissing:
		if f.Named != "" && !sharedLibrary(f.Named) || f.Entity != "" {
			return " If it is missing there, find what should provide it; if not, the application uses another place or name."
		}
	case ConditionRefused:
		if peer {
			return " If nothing listens there, look at that dependency's own state; if something does, the application uses another address."
		}
	case ConditionTimedOut:
		if peer {
			return " If it answers from the pod, compare its response time with that timeout; if not, look at the path to it and at its own state."
		}
	case ConditionDenied:
		if peer || f.Named != "" {
			return " If that identity lacks the permission, the access policy decides this failure; if it has it, the application uses another identity."
		}
	case ConditionInvalid:
		if f.Named != "" {
			return " If it differs from what is intended, that value explains the failure; if not, compare the form the application accepts."
		}
	}
	return ""
}

// readOnlyVolume reports that the operating system refused a write to the
// path the reason names.
func readOnlyVolume(f FailureDetail) bool {
	return strings.HasPrefix(f.Named, "/") && strings.Contains(strings.ToLower(f.Reported.Text), "read-only file system")
}

// outOfMemory reports that the runtime ran out of the memory it allows
// itself, which is no volume and no quota of a dependency.
func outOfMemory(f FailureDetail) bool {
	text := strings.ToLower(f.Reported.Text)
	return f.Condition == ConditionExhausted && (strings.Contains(text, "memory size") || strings.Contains(text, "heap space") || strings.Contains(text, "out of memory"))
}

// sharedLibrary reports the file name of a dynamically loaded library.
func sharedLibrary(name string) bool {
	return strings.HasSuffix(name, ".so") || strings.Contains(name, ".so.") || strings.HasSuffix(name, ".dylib") || strings.HasSuffix(name, ".dll")
}

// unfamiliarCheck is the next check for a failure whose kind no rule
// recognizes. It points to the application's own explanation when there is
// one, never claims that one is missing when it was withheld, and proposes
// no remedy.
func unfamiliarCheck(o Observation, during, where, code string) string {
	f, name := o.Detail.Failure, failureName(o)
	raised := ""
	if where != "" {
		raised = "; " + name + " was reported" + where
	}
	switch f.Reported.State {
	case ReasonStated:
		if f.Named != "" {
			return "Look up " + f.Named + ", which the reported reason names, where the application gets it from" + during + code +
				". If it is not as the reason requires, that explains the failure; if it is, the application reads another or an older copy" + raised + "."
		}
		find := "Identify"
		if where != "" {
			find = "Start" + where + ", where " + name + " was reported, and identify"
		}
		return find + " which input or outside state decides the outcome" + during + "; compare its present value with the reason the application gave" + code +
			". OpsCart has no more specific check for this reason."
	case ReasonWithheld:
		return "Read this run's log with authorized access: the application gave a reason for " + name + where + code +
			", but OpsCart withheld it because it could not be shown safely."
	}
	return "Inspect the code" + where + during + " for the condition that raises " + name + code +
		"; the report does not say why it failed."
}

// prefixed is prefix+s, or "" when s is empty.
func prefixed(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}
