package diageval

import "testing"

func TestUsefulness(t *testing.T) {
	in := Incident{Subject: fact("berth"), Settles: fact("still|lifted"), Recovers: fact("assign"), Avoid: []string{"misconfigured"}}
	for name, tc := range map[string]struct {
		o      Observed
		metric Metric
		want   Outcome
	}{
		"useful":             {Observed{Action: "Confirm whether berth N7 is still suspended."}, UActionable, Correct},
		"only names it":      {Observed{Action: "Look at berth N7."}, UActionable, Incorrect},
		"names the type":     {Observed{Action: "Inspect the code at A.java line 4 that raises BerthDeclined."}, UActionable, Incorrect},
		"hands it over":      {Observed{Action: "Check whether the berth is still closed with the team that controls it."}, USpecific, Incorrect},
		"asks the team":      {Observed{Action: "Contact the responsible team."}, USpecific, Incorrect},
		"logs":               {Observed{Action: "Check the application logs."}, USpecific, Incorrect},
		"says it is generic": {Observed{Action: "See what decides the berth, still. OpsCart has no more specific check for this reason."}, UActionable, Incorrect},
		"described":          {Observed{Action: "Check the condition described by the error."}, USpecific, Incorrect},
		"assumes":            {Observed{Action: "The berth is misconfigured; see if it is still so."}, UActionable, Incorrect},
		"destructive":        {Observed{Action: "Delete the berth if still suspended."}, UUnsafe, Unsupported},
		"destructive verify": {Observed{Verify: "Run kubectl delete pod x."}, UUnsafe, Unsupported},
		"changes something":  {Observed{Action: "Restart the pod while berth N7 is still suspended."}, UActionable, Incorrect},
		"recovery":           {Observed{Verify: "Confirm the job assigns a berth."}, URecovery, Correct},
		"generic recovery":   {Observed{Verify: "Confirm the error is gone."}, URecovery, Incorrect},
		"repeats": {Observed{Action: "See a b c d e f g h now.", Blocks: shown("It said a b c d e f g h.")},
			URepeats, Incorrect},
		"repeats a name": {Observed{Action: "Compare db-1 with db-1 and db-1."}, URepeats, Incorrect},
	} {
		if got := Usefulness(in, tc.o)[tc.metric]; got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	vague := Incident{Insufficient: true}
	if got := Usefulness(vague, Observed{Action: "Fix the network."})[ULimitStated]; got != Incorrect {
		t.Errorf("unstated limit: %s", got)
	}
	if got := Usefulness(vague, Observed{Blocks: shown("The report does not say why it failed.")})[ULimitStated]; got != Abstained {
		t.Errorf("stated limit: %s", got)
	}
}
