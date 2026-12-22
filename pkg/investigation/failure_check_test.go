package investigation

import (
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
		"names a resource": {FailureDetail{Reported: stated, Named: "ledger-2026"},
			"Compare ledger-2026, which the reported reason names, with what the application requires while settling batch (error code LX42); WindowGate was reported at Gate.java line 7."},
		"stated": {FailureDetail{Reported: stated},
			"Check the condition the reported reason describes while settling batch (error code LX42) with the system or team that controls it; WindowGate was reported at Gate.java line 7."},
		"withheld": {FailureDetail{Reported: ReportedReason{State: ReasonWithheld}},
			"Read this run's log with authorized access: the application gave a reason for WindowGate at Gate.java line 7 (error code LX42), but OpsCart withheld it because it could not be shown safely."},
		"absent": {FailureDetail{Reported: ReportedReason{State: ReasonAbsent}},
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
			Detail{Exception: "X", Failure: FailureDetail{Kind: KindException, Uncaught: true, Reported: r}})))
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
