package investigation

import (
	"cmp"
	"strings"
	"testing"
)

// loop is a container in a restart loop whose latest run has no Killing event:
// failures and kills are what the events of this pod still count.
type loop struct {
	kind                      string // liveness unless set
	reason                    string
	exit, restarts, threshold int
	start, end, delay         int
	failures, kills           int
	logged                    int // status the run's own log shows for the probe's request
}

func (l loop) build(f podFixture) Case {
	kind := cmp.Or(l.kind, ProbeLiveness)
	cfg := f.httpProbe("web", kind, "/this-path-does-not-exist", "http", l.threshold)
	cfg.Detail.Probe.InitialDelay = l.delay
	run := f.ended("web", RecencyPrevious, l.reason, l.exit, l.start, l.end)
	obs := []Observation{f.policy("Always"), cfg, run, f.waiting("web", "CrashLoopBackOff", l.restarts)}
	if l.failures > 0 {
		obs = append(obs, f.probeFailed("web", kind, 404, l.failures, -1900))
	}
	if l.kills > 0 {
		k := f.kill("web", kind, -2000)
		k.Detail.Count = l.kills
		obs = append(obs, k)
	}
	if l.logged > 0 {
		o := Observation{Code: CodeProbeRequestLogged, Source: SourceContainerLog, Strength: StrengthReported, Target: run.Target,
			Status: l.logged, Support: []string{"log1"}, Detail: Detail{Path: "/this-path-does-not-exist", Count: 1, Probe: ProbeDetail{Kind: kind}}}
		obs = append(obs, o)
	}
	return f.newCase(obs...)
}

// A restart loop is attributed to its failing probe, as probable, from what
// the events of the same pod still count.
func TestProbeRestartPattern(t *testing.T) {
	base := loop{reason: "Completed", restarts: 19, threshold: 1, start: -100, end: -95, delay: 3, failures: 8, kills: 6}
	edit := func(change func(*loop)) loop { l := base; change(&l); return l }
	for name, tc := range map[string]struct {
		loop loop
		want bool
	}{
		"killed repeatedly":              {base, true},
		"killed repeatedly, threshold 3": {edit(func(l *loop) { l.threshold, l.end = 3, -75 }), true},
		"threshold 3, whole-second skew": {edit(func(l *loop) { l.threshold, l.end = 3, -78 }), true},
		"threshold 3, just too short":    {edit(func(l *loop) { l.threshold, l.end = 3, -79 }), false},
		// 8 failures and 6 Killing events, but three failures take 23 s.
		"threshold 3, run of 5 s":          {edit(func(l *loop) { l.threshold = 3 }), false},
		"unknown threshold":                {edit(func(l *loop) { l.threshold = 0 }), false},
		"startup, killed repeatedly":       {edit(func(l *loop) { l.kind = ProbeStartup }), true},
		"startup, threshold 3":             {edit(func(l *loop) { l.kind, l.threshold, l.end = ProbeStartup, 3, -75 }), true},
		"startup, threshold 3, run of 5 s": {edit(func(l *loop) { l.kind, l.threshold = ProbeStartup, 3 }), false},
		"no killing event, threshold 1":    {edit(func(l *loop) { l.kills = 0 }), true},
		"exit 137":                         {edit(func(l *loop) { l.reason, l.exit = "Error", 137 }), true},
		"exit 143":                         {edit(func(l *loop) { l.reason, l.exit = "Error", 143 }), true},
		"only the log, threshold 1":        {edit(func(l *loop) { l.kills, l.failures, l.logged = 0, 0, 404 }), true},
		"only the log, threshold 3":        {edit(func(l *loop) { l.kills, l.failures, l.logged, l.threshold = 0, 0, 404, 3 }), false},
		"only the log, request succeeded":  {edit(func(l *loop) { l.kills, l.failures, l.logged = 0, 0, 200 }), false},
		"no killing event, threshold 3":    {edit(func(l *loop) { l.kills, l.threshold = 0, 3 }), false},
		"no killing event, one failure":    {edit(func(l *loop) { l.kills, l.failures = 0, 1 }), false},
		"one killing event":                {edit(func(l *loop) { l.kills = 1 }), false},
		"exit 1":                           {edit(func(l *loop) { l.reason, l.exit = "Error", 1 }), false},
		"OOMKilled":                        {edit(func(l *loop) { l.reason, l.exit = "OOMKilled", 137 }), false},
		"one restart":                      {edit(func(l *loop) { l.restarts = 1 }), false},
		"run shorter than initial delay":   {edit(func(l *loop) { l.delay = 10 }), false},
	} {
		t.Run(name, func(t *testing.T) {
			for _, f := range pods() {
				r := mustMatch(t, DiagnoseKubernetes, tc.loop.build(f))
				if got := containsCode(findingCodes(r), FindingProbeRestart); got != tc.want {
					t.Fatalf("attributed %v, want %v: %v", got, tc.want, findingCodes(r))
				}
				if !tc.want {
					for _, x := range r.Findings {
						if x.Certainty != "" {
							t.Errorf("certainty %q on %s", x.Certainty, x.Code)
						}
					}
					continue
				}
				p := r.Findings[0]
				if p.Code != FindingProbeRestart || p.Certainty != CertaintyProbable || !hasLimitCode(p, GapRestartEventMissing) ||
					!strings.Contains(p.Summary, "/this-path-does-not-exist") || !strings.Contains(p.Summary, "404") {
					t.Errorf("primary %+v", p)
				}
				if strings.Contains(resultText(r), "not evidence about") {
					t.Errorf("contradicts the attribution: %s", resultText(r))
				}
				if a := recommendationFor(t, r, ActionVerifyProbeEndpoint); !strings.Contains(a.Summary, "correct the probe's path, or add that endpoint") {
					t.Errorf("check %q", a.Summary)
				}
				if containsAction(r, ActionCheckRestartTrigger) || containsAction(r, ActionCheckKillSource) {
					t.Error("asks for the trigger it attributed")
				}
				assertNoUnsupported(t, r)
			}
		})
	}
	// Without its period a threshold above 1 has no known duration.
	c := edit(func(l *loop) { l.threshold, l.end = 3, -40 }).build(pods()[0])
	for i := range c.Evidence {
		c.Evidence[i].Detail.Probe.Period = 0
	}
	if r := mustMatch(t, DiagnoseKubernetes, c); containsCode(findingCodes(r), FindingProbeRestart) {
		t.Error("attributed with an unknown period")
	}
}

// A failure the application reported in the same run still leads.
func TestProbeRestartPatternBesideApplicationFailure(t *testing.T) {
	f := pods()[0]
	c := loop{reason: "Completed", restarts: 19, threshold: 1, start: -100, end: -95, delay: 3, failures: 8, kills: 6}.build(f)
	run := c.Evidence[2].Target
	o := obsFailure(run, "log1", Detail{Exception: "ValueError", Failure: FailureDetail{Format: FormatPython, Kind: KindException, Uncaught: true}})
	o.ID = "app1"
	c.Evidence = append(c.Evidence, o)
	r := mustMatchLocal(t, c, LogRead{ID: "log1", Target: run, Outcome: ReadLines, Lines: 3, Recognized: 1})
	if r.Result.Findings[0].Code != FindingApplicationFailure || !containsCode(findingCodes(r.Result), FindingProbeRestart) {
		t.Errorf("findings %v", findingCodes(r.Result))
	}
}

func mustMatchLocal(t *testing.T, c Case, reads ...LogRead) Local {
	t.Helper()
	l, err := DiagnoseLocal(LocalInput{Case: c, Logs: LogsRequested, Reads: reads})
	if err != nil || !l.Matched {
		t.Fatalf("matched %v err %v", l.Matched, err)
	}
	return l
}

func TestValidateCertainty(t *testing.T) {
	for name, tc := range map[string]struct {
		certainty Certainty
		limits    []Gap
		ok        bool
	}{
		"unstated":                           {"", nil, true},
		"probable names what is missing":     {CertaintyProbable, []Gap{{Code: GapRestartEventMissing}}, true},
		"probable without a gap":             {CertaintyProbable, nil, false},
		"confirmed":                          {CertaintyConfirmed, nil, true},
		"confirmed with other limit":         {CertaintyConfirmed, []Gap{{Code: GapPreviousRun}}, true},
		"confirmed with an unverified cause": {CertaintyConfirmed, []Gap{{Code: GapCauseUnverified}}, false},
		"unknown value":                      {"certain", nil, false},
	} {
		if got := validCertainty(Finding{Certainty: tc.certainty, Limits: tc.limits}); got != tc.ok {
			t.Errorf("%s: valid %v", name, got)
		}
	}
	r := validResult()
	r.Findings[0].Certainty, r.Findings[0].Limits = CertaintyProbable, nil
	if r.Validate() == nil {
		t.Error("Validate accepts a probable finding without a gap")
	}
}
