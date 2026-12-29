package logsignal

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

func locate(t *testing.T, ending Ending, lines ...string) ([]Report, *Examination) {
	t.Helper()
	e, err := Examine(context.Background(), []byte(strings.Join(lines, "\n")+"\n"), Read{Evidence: "log", Ending: ending})
	if err != nil {
		t.Fatal(err)
	}
	Relate([]*Examination{e}, true)
	c := e.Candidates(0)
	return e.Reports(c, investigation.SelectFailure(c, ending == EndingHealthy)), e
}

// The lines that say what failed are found by the structure of each runtime.
func TestStatedLines(t *testing.T) {
	for name, tc := range map[string]struct {
		lines  []string
		stated []int
	}{
		"java": {[]string{"2026-01-01 10:00:00 ERROR [main] c.e.App : start failed", "com.example.Refused: ledger is closed", "\tat com.example.App.run(App.java:9)",
			"Caused by: java.io.IOException: disk full", "\tat com.example.Disk.write(Disk.java:4)"}, []int{0, 1, 3}},
		"dotnet": {[]string{"fail: Contoso.Orders.Worker[0]", "      Could not open the order queue", "      System.InvalidOperationException: queue is disabled",
			"         at Contoso.Orders.Worker.Run() in /src/Worker.cs:line 12"}, []int{0, 1, 2}},
		"rust": {[]string{"thread 'main' panicked at src/store.rs:88:14:", "cannot open ledger: permission denied", "note: run with `RUST_BACKTRACE=1` environment variable"}, []int{0, 1}},
		"spring": {[]string{"2026-01-01 10:00:00.000 ERROR 1 --- [main] o.s.b.d.LoggingFailureAnalysisReporter :", "", "***************************", "APPLICATION FAILED TO START",
			"***************************", "", "Description:", "", "Web server failed to start. Port 8080 was already in use.", "", "Action:", "", "Stop the other process."}, []int{0, 8}},
	} {
		reports, e := locate(t, EndingFailed, tc.lines...)
		if len(reports) == 0 || reports[0].Standing != StandingLead {
			t.Errorf("%s: %+v", name, reports)
			continue
		}
		if got := e.Stated(reports[0]); !reflect.DeepEqual(got, tc.stated) {
			t.Errorf("%s: stated %v, want %v", name, got, tc.stated)
		}
	}
}

func TestReportStanding(t *testing.T) {
	const down, up = "level=error msg=\"failed to connect broker\" err=\"i/o timeout\"", "level=info msg=\"broker reconnected after 2 attempts\""
	const ledger = "2026-01-01 10:00:00 FATAL cannot open ledger: permission denied"
	for name, tc := range map[string]struct {
		ending Ending
		lines  []string
		want   []Standing
	}{
		"a success follows":          {EndingUnready, []string{down, up}, []Standing{StandingAside}},
		"another failure leads":      {EndingFailed, []string{down, up, ledger}, []Standing{StandingAside, StandingLead}},
		"once in a ready container":  {EndingHealthy, []string{"ERROR failed to load report: timeout", "INFO serving"}, []Standing{StandingOpen}},
		"two that nothing separates": {EndingFailed, []string{"ERROR payment worker stopped: queue unavailable", "ERROR report generator stopped: template missing"}, []Standing{StandingLead, StandingLead}},
		"an exception after a record that ignores its own error": {EndingFailed, []string{"ERROR app.metrics push failed, ignoring: gateway not reachable", "Traceback (most recent call last):",
			`  File "/app/score.py", line 77, in score`, "ValueError: model expects 42 features"}, []Standing{StandingOpen}},
	} {
		reports, _ := locate(t, tc.ending, tc.lines...)
		var got []Standing
		for _, r := range reports {
			got = append(got, r.Standing)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %v", name, reports, tc.want)
		}
	}
	reports, _ := locate(t, EndingFailed, ledger, ledger, ledger)
	if len(reports) != 3 || reports[0].Again || !reports[1].Again || !reports[2].Again {
		t.Errorf("repeats: %+v", reports)
	}
}
