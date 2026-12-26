package investigation

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The next check of a failure nobody recognizes depends on what is known of
// its explanation. Only a report without one is said to lack it.
func TestUnfamiliarFailureCheck(t *testing.T) {
	stated := ReportedReason{State: ReasonStated, Text: "window ledger-2026 is closed"}
	for name, tc := range map[string]struct {
		f    FailureDetail
		want string
	}{
		"names a resource": {FailureDetail{FailureText: FailureText{Reported: stated}, Named: "ledger-2026"},
			"Look up ledger-2026, which the reported reason names, where the application gets it from while settling batch (error code LX42). " +
				"If it is not as the reason requires, that explains the failure; if it is, the application reads another or an older copy; WindowGate was reported at Gate.java line 7."},
		"stated": {FailureDetail{FailureText: FailureText{Reported: stated}},
			"Start at Gate.java line 7, where WindowGate was reported, and identify which input or outside state decides the outcome while settling batch; compare its present value with the reason the application gave (error code LX42). OpsCart has no more specific check for this reason."},
		"withheld": {FailureDetail{FailureText: FailureText{Reported: ReportedReason{State: ReasonWithheld}}},
			"Read this run's log with authorized access: the application gave a reason for WindowGate at Gate.java line 7 (error code LX42), but OpsCart withheld it because it could not be shown safely."},
		"absent": {FailureDetail{FailureText: FailureText{Reported: ReportedReason{State: ReasonAbsent}}},
			"Inspect the code at Gate.java line 7 while settling batch for the condition that raises WindowGate (error code LX42); the report does not say why it failed."},
	} {
		got := failureCheck(Observation{Detail: Detail{Exception: "a.b.WindowGate", File: "Gate.java", Line: 7,
			Operation: "settle_batch", Reason: "LX42", Failure: tc.f}})
		if got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
		if tc.f.Reported.State != ReasonAbsent && strings.Contains(got, "does not say") {
			t.Errorf("%s: denies a reason that exists", name)
		}
		if strings.Contains(got, stated.Text) {
			t.Errorf("%s: a check repeats the reason", name)
		}
	}
}

// A statement chooses the check when it is about the same kind of problem as
// the condition; it is attributed to the application, and names no owner,
// value or remedy of its own.
func TestStatementCheck(t *testing.T) {
	stated := ReportedReason{State: ReasonStated, Text: "x"}
	for name, tc := range map[string]struct {
		c    Condition
		st   Statement
		want string
		not  string
	}{
		"passing state": {"", Statement{AssertState, "berth N7", "suspended", ""}, "Check whether berth N7 is still suspended, as the application reports.", ""},
		"other state":   {"", Statement{AssertState, "fleet group", "grounded", ""}, "Check the current state of the fleet group, which the application reports as grounded", "still"},
		"requirement":   {"", Statement{AssertRequires, "plan A", "requires version 7", "version 5"}, "with what it found: version 5", ""},
		"comparison":    {"", Statement{AssertDiffers, "cursor 4", "is behind", "segment 9"}, "the first is behind the second", ""},
		"holder":        {ConditionTimedOut, Statement{AssertHeld, "lease a-1", "", "worker-b"}, "Check whether worker-b still holds lease a-1", "reachable"},
		"denial":        {ConditionDenied, Statement{AssertDenied, "role w", "PutObject", "ledger"}, "Check whether the role w is granted PutObject on ledger.", ""},
		"untrusted":     {ConditionInvalid, Statement{AssertUntrusted, "certificate", "", ""}, "the peer the application connects to presents", "renew"},
		"other kind":    {ConditionDenied, Statement{AssertAbsent, "policy p-1", "", ""}, "Identify the identity", "policy p-1"},
		"two values":    {"", Statement{AssertConflict, "tray 4 holds 22 tiles", "", "the plan lists 24"}, "Look up both values the application sets against each other: tray 4 holds 22 tiles; the plan lists 24.", ""},
		"a fact":        {"", Statement{AssertFact, "recipe G-14", "recipe G-14 lost its approval", ""}, "compare it with what the application reports: recipe G-14 lost its approval. If they agree", ""},
		"shown already": {"", Statement{AssertFact, "recipe G-14", "x", ""}, "compare it with the reason the application gave. If they agree", "reports: x"},
		"only a noun":   {ConditionNotFound, Statement{AssertAbsent, "host", "", ""}, "Identify which", "the host exists"},
	} {
		o := Observation{Detail: Detail{Exception: "a.B", Failure: FailureDetail{Condition: tc.c, FailureText: FailureText{Reported: stated, Statement: tc.st}}}}
		if got := failureCheck(o); !strings.Contains(got, tc.want) || tc.not != "" && strings.Contains(got, tc.not) || len(got) > maxSummaryLength {
			t.Errorf("%s: %s", name, got)
		}
	}
	for _, bad := range []Statement{{AssertState, "a", "", ""}, {"", "a", "", ""}, {AssertHeld, "", "", "b"}, {"other", "a", "", ""},
		{AssertHeld, strings.Repeat("x", MaxPhrase+1), "", ""}, {AssertHeld, "a\nb", "", ""}} {
		if (FailureDetail{FailureText: FailureText{Reported: stated, Statement: bad}}).valid() {
			t.Errorf("accepted %+v", bad)
		}
	}
	if (FailureDetail{FailureText: FailureText{Statement: Statement{AssertHeld, "a", "", ""}}}).valid() {
		t.Error("a statement without a stated reason was accepted")
	}
}

// Every kind of statement says how recovery is seen.
func TestStatementRecovery(t *testing.T) {
	seen := map[string]Assertion{}
	for _, a := range []Assertion{AssertState, AssertRequires, AssertDiffers, AssertHeld, AssertInUse, AssertRejected, AssertDenied, AssertLogin,
		AssertAbsent, AssertUnset, AssertExhausted, AssertContent, AssertDeadlock, AssertUntrusted, AssertThrottled, AssertUnreachable, AssertClock} {
		got := recoveredClause(Observation{Detail: Detail{Failure: FailureDetail{FailureText: FailureText{Statement: Statement{a, "item a-1", "stopped", "b-2"}}}}})
		if other, dup := seen[got]; dup || got == "" || got == "a new run no longer reports the failure" {
			t.Errorf("%s: %q (as %s)", a, got, other)
		}
		seen[got] = a
	}
}

// A statement is read from the reported reason and, like it, stays within
// the request: no encoding carries it to a store, a log or a provider.
func TestStatementIsNotSerialized(t *testing.T) {
	data, err := json.Marshal(FailureDetail{FailureText: FailureText{Reported: ReportedReason{State: ReasonStated, Text: "berth N7 is suspended"},
		Statement: Statement{AssertState, "berth N7", "suspended", ""}}})
	if err != nil || strings.Contains(string(data), "berth") || strings.Contains(string(data), "suspended") {
		t.Errorf("%s, %v", data, err)
	}
}

// An expiry is confirmed before anything is renewed, and the check names no
// place the credential is supposed to be stored.
func TestExpiredCheck(t *testing.T) {
	got := failureCheck(Observation{Detail: Detail{Host: "settings.example.test",
		Failure: FailureDetail{Condition: ConditionExpired, Subject: "client_secret"}}})
	if got != "Confirm with its issuer that the client secret the application uses for settings.example.test has expired, and find out where the application obtains it before planning a renewal." {
		t.Error(got)
	}
	got = failureCheck(Observation{Detail: Detail{Failure: FailureDetail{Condition: ConditionExpired, Subject: "client_secret", Disposition: DispositionSimulated}}})
	if strings.Contains(got, "expired") || !strings.Contains(got, "fault drill") {
		t.Errorf("simulated: %s", got)
	}
}

// A reason is bounded, on one line, valid text and consistent with its
// state; a rejected one never appears in the error.
func TestReportedReasonValidation(t *testing.T) {
	s := subjects[0]
	diagnose := func(r ReportedReason) error {
		_, _, err := DiagnoseApplicationFailure(s.newCase(obsFailure(s.container("app", RecencyPrevious), "log1",
			Detail{Exception: "X", Failure: FailureDetail{Kind: KindException, Uncaught: true, FailureText: FailureText{Reported: r}}})))
		return err
	}
	for name, r := range map[string]ReportedReason{
		"empty text":          {State: ReasonStated},
		"text without state":  {Text: "MARKER"},
		"withheld with text":  {State: ReasonWithheld, Text: "MARKER"},
		"absent with context": {State: ReasonAbsent, Context: "MARKER"},
		"unknown state":       {State: "maybe", Text: "MARKER"},
		"too long":            {State: ReasonStated, Text: "MARKER" + strings.Repeat("x", MaxReason)},
		"long context":        {State: ReasonStated, Text: "MARKER", Context: strings.Repeat("x", MaxReasonContext+1)},
		"two lines":           {State: ReasonStated, Text: "MARKER\nx"},
		"invalid text":        {State: ReasonStated, Text: "MARKER\xff"},
	} {
		if err := diagnose(r); !errors.Is(err, ErrInvalidInput) || strings.Contains(err.Error(), "MARKER") {
			t.Errorf("%s: err %v", name, err)
		}
	}
	if err := diagnose(ReportedReason{State: ReasonStated, Text: "wie „währung“ fehlt", Context: "倉庫"}); err != nil {
		t.Error(err)
	}
}
