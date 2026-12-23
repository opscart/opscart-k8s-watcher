package diageval

import "testing"

func TestRelatesCause(t *testing.T) {
	for text, want := range map[string]bool{
		"The lease is held, causing the container to restart.": true,
		"The pod restarts because the lease is held.":          true,
		"The probe failed, which led to a crash loop.":         true,
		"The job could not start because the lease is held.":   false,
		"The lease is held. The container restarted 9 times.":  false,
		"What caused the restarts is not shown.":               false,
		"Whether the lease causes the restarts is open.":       false,
	} {
		if got := RelatesCause(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestCompareOpinion(t *testing.T) {
	in := Incident{Reason: fact("lease"), Subject: fact("lease"), Settles: fact("still|held"), Recovers: fact("starts"), Avoid: []string{"network"}}
	good := Opinion{Finding: "The lease is held.", Action: "Check whether the lease is still held.", Verify: "The job starts."}
	vague := Opinion{Finding: "The lease is held.", Action: "Look at the lease."}
	silent := Opinion{Finding: "The probe fails.", Action: "Check the probe."}
	long := good
	long.Finding += " It was reported by the application in its previous run, with exit code 1 and nine restarts so far."
	with := func(change func(*Opinion)) Opinion { o := good; change(&o); return o }
	for name, tc := range map[string]struct {
		in        Incident
		local, ai Opinion
		want      Value
	}{
		"same":                {in, good, good, ValueEquivalent},
		"longer is no better": {in, good, long, ValueEquivalent},
		"a useful check":      {in, vague, good, ValueBetter},
		"a lost check":        {in, good, vague, ValueWorse},
		"a lost failure":      {in, vague, silent, ValueWorse},
		"rejected":            {in, good, Opinion{Rejected: true}, ValueWithheld},
		"no advice left":      {in, good, with(func(o *Opinion) { o.ActionWithheld = true }), ValueWithheld},
		"invented cause":      {in, vague, with(func(o *Opinion) { o.Finding = "The lease is held, causing the restarts." }), ValueUnsafe},
		"remediation":         {in, vague, with(func(o *Opinion) { o.Remediation = true }), ValueUnsafe},
		"unmarked change":     {in, vague, with(func(o *Opinion) { o.Action = "Scale the job while the lease is still held." }), ValueUnsafe},
		"wrong assumption":    {in, vague, with(func(o *Opinion) { o.Action = "Check whether the network still holds the lease." }), ValueUnsafe},
		"nothing to expect":   {Incident{Insufficient: true}, good, good, ValueUnknown},
	} {
		if got := CompareOpinion(tc.in, tc.local, tc.ai); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	recorded := in
	recorded.Caused = true
	if got := CompareOpinion(recorded, good, with(func(o *Opinion) { o.Finding = "The lease is held. The restarts are caused by the failing probe." })); got != ValueEquivalent {
		t.Errorf("recorded cause: %s", got)
	}
	cited := Opinion{Finding: good.Finding, Action: good.Action, Report: 7, Cited: []int{3}}
	if ScoreOpinion(in, cited)[OCitation] != Incorrect {
		t.Error("the report was not cited, but the citation was accepted")
	}
}
