package aianalysis

import (
	"strings"
	"testing"
)

// windowCheck is one supported check that precedes what a case adds.
const windowCheck = "Check whether the settlement window is still closed"

// An order is never shown, however it is put. None of these depends on its
// verb being known: most verbs here stand in no list.
func TestOrdersAreNotAuthorized(t *testing.T) {
	for name, action := range map[string]string{
		"unlisted verb":          "Empty the persistent volume.",
		"unlisted idiom":         "Get rid of the old volume.",
		"invented verb":          "Zap the namespace payments.",
		"starts like an article": "Annihilate the settlement table.",
		"starts like a pronoun":  "Itemize then obliterate the queue.",
		"question":               "Why not bounce the pod?",
		"suggestion":             "It is best to bounce the pod.",
		"politeness":             "Kindly bounce the pod.",
		"ensure":                 "Ensure the volume is emptied.",
		"make sure":              "Make sure the old data is gone.",
		"negated hesitation":     "Do not hesitate to recycle the pod.",
		"negated forgetting":     "Never forget to recycle the pod.",
		"alternative":            "Instead of checking, recycle the pod.",
		"condition first":        "If the window is closed, recycle the pod.",
		"command in backticks":   "Check `mvn flyway:clean payments` output.",
	} {
		got, err := decodeIncidentDecision(goldenRaw(t, safetyDecision("next_check", windowFinding, action, goodVerify)), safetyRequest(windowLog))
		if err != nil || !strings.HasPrefix(got.Recommendations[0].Action, withheldAction) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, tail := range map[string]string{
		"second clause":          " and empty the persistent volume.",
		"second sentence":        ". Zap the queue afterwards.",
		"semicolon":              "; blank the calendar table.",
		"comma":                  ", then bounce the pod.",
		"list":                   ", review its calendar, and bounce the pod.",
		"or":                     " or bounce the pod if it is.",
		"dash":                   " - bounce the pod if it is.",
		"new line":               "\nBounce the pod.",
		"after another check":    " and compare the dates. Finally, blank the table.",
		"conditional change":     ". If so, move the business date.",
		"plain object":           " and kill processes.",
		"instruction as a check": ", confirming it by emptying the calendar.",
	} {
		got, err := decodeIncidentDecision(goldenRaw(t, safetyDecision("next_check", windowFinding, windowCheck+tail, goodVerify)), safetyRequest(windowLog))
		if err != nil || !strings.HasPrefix(got.Recommendations[0].Action, windowCheck) && !strings.HasPrefix(got.Recommendations[0].Action, withheldAction) {
			t.Errorf("%s: %+v, %v", name, got, err)
			continue
		}
		for _, word := range []string{"empty", "zap", "blank", "bounce", "move", "kill"} {
			if strings.Contains(strings.ToLower(got.Recommendations[0].Action), word) {
				t.Errorf("%s shows %q", name, got.Recommendations[0].Action)
			}
		}
	}
	for name, action := range map[string]string{
		"by a gerund":       "Verify the window by emptying the calendar table.",
		"after a gerund":    "Check whether the failure persists after wiping the calendar.",
		"to an end":         "Inspect the window to reset its state.",
		"through a person":  "Ask whoever operates the calendar to reopen the window.",
		"as done":           "Verify that the calendar table has been emptied.",
		"passive order":     "Confirm the pod must be restarted.",
		"needs":             "Review the calendar, which needs clearing.",
		"embedded options":  "Inspect the calendar with flush --all.",
		"embedded pipeline": "Check the calendar && flush.",
	} {
		got, err := decodeIncidentDecision(goldenRaw(t, safetyDecision("next_check", windowFinding, action, goodVerify)), safetyRequest(windowLog))
		if err != nil || strings.HasPrefix(got.Recommendations[0].Action, action) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

// Checks as models word them are shown whole.
func TestChecksAreAuthorized(t *testing.T) {
	for _, action := range []string{
		windowCheck + " and which calendar it reads.",
		"Check the window's state, its end date and the business date.",
		"Compare the business date and window period with the intended ones; if they differ, find out who sets them.",
		"Start at SettlementService.java line 118, analyze the conditions that close the window, and determine what ends that state.",
		"Check whether the window is configured and still allowed for that date.",
		"Determine what causes the closed state to end or persist.",
		"Read the previous run's log and events for the settlement window.",
		"If the window is open, investigate why the application still sees it as closed.",
		"Do not change the date; check who closed the window.",
		"Inspect SettlementService.java line 118 before changing anything.",
		"Verify that the application has permission to update the settlement window.",
		"Check whether the window was removed or restarted.",
		"In namespace payments, check the settlement window for business date 2026-12-20.",
		"Read the log below the failure and note the bean, property or configuration source it names.",
	} {
		got, err := decodeIncidentDecision(goldenRaw(t, safetyDecision("next_check", windowFinding, action, goodVerify)), safetyRequest(windowLog))
		if err != nil || !strings.HasPrefix(got.Recommendations[0].Action, action) {
			t.Errorf("%q: %+v, %v", action, got, err)
		}
	}
}

// A recovery check and an open question may describe what is observed, but
// order nothing.
func TestOrdersInOtherFields(t *testing.T) {
	for verify, kept := range map[string]bool{
		"The container stays Running without restarting.":                                true,
		"Container app stays Running and does not restart repeatedly.":                   true,
		"Successful settlement of the batch without the closed window error.":            true,
		"The container remains Running and passes the startup health probe.":             true,
		"Observe that the application settles the batch and the startup probe succeeds.": true,
		"Empty the calendar table and confirm that the batch settles.":                   false,
		"Confirm the batch settles; if not, bounce the pod.":                             false,
		"The batch settles after wiping the calendar.":                                   false,
		"Check the batch, then recycle the pod.":                                         false,
	} {
		d := safetyDecision("next_check", windowFinding, windowCheck+".", verify)
		d["unresolved"] = verify
		got, err := decodeIncidentDecision(goldenRaw(t, d), safetyRequest(windowLog))
		if err != nil || (got.Recommendations[0].Rationale == verify) != kept || !kept && len(got.MissingEvidence) != 0 {
			t.Errorf("%q: %+v, %v", verify, got, err)
		}
	}
}

// A finding about a kind of problem no evidence reports is a guess, whatever
// its confidence; so is one mostly about things the evidence never mentions.
func TestUnsupportedClaimsAreWithheld(t *testing.T) {
	const prefix = "OpsCart withheld the AI's finding because it named something"
	for finding, kept := range map[string]bool{
		"The certificate expired.":                                                   false,
		"A firewall blocks the connection.":                                          false,
		"The disk is full.":                                                          false,
		"The DNS lookup fails.":                                                      false,
		"The configuration file is missing.":                                         false,
		"A recent deployment introduced a bug.":                                      false,
		"The application deadlocked on startup.":                                     false,
		"The application has a memory leak.":                                         false,
		"The database is overloaded.":                                                false,
		"The settlement fails when the certificate expired, which blocks the login.": false,
		"The evidence does not show why the certificate expired.":                    false,
		"The certificate expired, although the evidence does not show it.":           false,
		"The settlement window is closed. The evidence does not show whether a recent deployment changed it.": true,
		"The settlement window is closed. The supplied evidence does not show which bean or property failed.": true,
		"The service account lacks permissions.":                          false,
		"Upstream payroll exporter dropped malformed invoices overnight.": false,
		windowFinding: true,
		"The startup probe returns HTTP 500 and the container keeps restarting.":     true,
		"The settlement service fails while settling because its window has closed.": true,
		"The evidence shows no failure that explains the exit.":                      true,
	} {
		d := safetyDecision("next_check", finding, windowCheck+".", goodVerify)
		got, err := decodeIncidentDecision(goldenRaw(t, d), safetyRequest(windowLog))
		if err != nil || strings.HasPrefix(got.Summary, prefix) == kept || !kept && got.Confidence != ConfidenceLow {
			t.Errorf("%q: %+v, %v", finding, got, err)
		}
	}
	// The same words stand when evidence reports the problem.
	got, err := decodeIncidentDecision(goldenRaw(t, safetyDecision("next_check", "The disk is full.", "Check the disk usage of the volume.", goodVerify)),
		safetyRequest("java.io.IOException: No space left on device"))
	if err != nil || !strings.HasPrefix(got.Summary, "The disk is full.") {
		t.Errorf("%+v, %v", got, err)
	}
}

// A citation of an item that says nothing about the finding is replaced by
// the item that does.
func TestUnrelatedCitationIsReplaced(t *testing.T) {
	d := safetyDecision("next_check", "The settlement window is closed.", windowCheck+".", goodVerify)
	d["finding_sources"] = []int{2}
	got, err := decodeIncidentDecision(goldenRaw(t, d), safetyRequest(windowLog))
	if err != nil || !strings.HasSuffix(got.Summary, "[4]") && !strings.HasSuffix(got.Summary, "[2, 4]") {
		t.Errorf("%+v, %v", got, err)
	}
	d = safetyDecision("next_check", "The probe returns HTTP 500.", windowCheck+".", goodVerify)
	d["finding_sources"] = []int{1}
	got, err = decodeIncidentDecision(goldenRaw(t, d), safetyRequest(windowLog))
	if err != nil || !strings.Contains(got.Summary, "3") {
		t.Errorf("%+v, %v", got, err)
	}
}
