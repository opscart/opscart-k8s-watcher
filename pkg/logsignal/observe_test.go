package logsignal

import (
	"fmt"
	"go/parser"
	gotoken "go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

const sentinel = "S3NT1NEL-c2VjcmV0LXZhbHVlLXNob3VsZC1uZXZlci1sZWFr"

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func stamp(seconds int, record string) string {
	return t0.Add(time.Duration(seconds)*time.Second).Format(time.RFC3339Nano) + " " + record + "\n"
}

func subject() investigation.Target {
	return investigation.Target{Cluster: "lab-a", Namespace: "apps", WorkloadKind: "Deployment", WorkloadName: "api"}
}

func read(container string, recency investigation.Recency) Read {
	t := subject()
	t.PodName, t.PodUID, t.Container, t.Recency = "api-1", "uid-1", container, recency
	return Read{Target: t, Evidence: "log1", CollectedAt: t0.Add(time.Hour)}
}

func observe(r Read, records ...string) Reading {
	var b strings.Builder
	for i, rec := range records {
		b.WriteString(stamp(i, rec))
	}
	return Observe([]byte(b.String()), r)
}

func diagnosisCase(obs ...investigation.Observation) investigation.Case {
	return investigation.Case{ID: "case", Target: subject(), CapturedAt: t0.Add(time.Hour),
		AssessedAt: t0.Add(time.Hour), Evidence: obs}
}

// An explicit expiry, a 401 without one and a fault drill's simulated expiry
// stay distinct, and only the explicit statement supports an expiry finding.
func TestObserveTokenExpiry(t *testing.T) {
	cases := []struct {
		name    string
		record  string
		expiry  investigation.Expiry
		finding investigation.FindingCode
		outcome investigation.Outcome
	}{
		{"explicit expiry", "ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: client secret expired",
			investigation.ExpiryReported, investigation.FindingTokenExpiryReported, investigation.OutcomeSupported},
		{"unexplained 401", "ERROR operation=acquire_token dependency=mock-identity status=401",
			investigation.ExpiryNone, investigation.FindingTokenRejected, investigation.OutcomePartial},
		{"simulated expiry", "ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired",
			investigation.ExpirySimulated, investigation.FindingTokenRejected, investigation.OutcomePartial},
		{"json explicit", `{"level":"error","msg":"failed to acquire token","dependency":"entra","status":401,"error":"client secret has expired"}`,
			investigation.ExpiryReported, investigation.FindingTokenExpiryReported, investigation.OutcomeSupported},
		{"json drill", `{"msg":"token request failed","status":401,"error":"credential expired","fault":"expired-secret"}`,
			investigation.ExpirySimulated, investigation.FindingTokenRejected, investigation.OutcomePartial},
		{"text 401", "failed to obtain access token: status 401 Unauthorized",
			investigation.ExpiryNone, investigation.FindingTokenRejected, investigation.OutcomePartial},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := observe(read("app", investigation.RecencyCurrent), "starting", tc.record)
			if len(got.Observations) != 1 || got.Omitted != 0 {
				t.Fatalf("observations %d omitted %d", len(got.Observations), got.Omitted)
			}
			o := got.Observations[0]
			if o.Code != investigation.CodeRequestFailed || o.Status != 401 || o.Strength != investigation.StrengthReported ||
				o.Detail.Operation != TokenOperation || o.Detail.Expiry != tc.expiry || !o.EvidenceAt.Equal(t0.Add(time.Second)) {
				t.Fatalf("observation %+v", o)
			}
			r, matched, err := investigation.DiagnoseToken(diagnosisCase(got.Observations...))
			if err != nil || !matched || r.Findings[0].Code != tc.finding || r.Outcome != tc.outcome {
				t.Fatalf("matched %v err %v result %+v", matched, err, r)
			}
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A 401 alone never establishes expiry, a drill without a stated expiry and
// an ambiguous record are omitted, and a request this application received is
// no token failure of its own.
func TestObserveTokenRejects(t *testing.T) {
	cases := []struct {
		name    string
		record  string
		omitted int
	}{
		{"drill without expiry", "operation=acquire_token status=401 detail=simulated outage", 1},
		{"two statuses", "token request failed status 401 then status 503", 1},
		{"success", "token acquisition succeeded after status 401", 1},
		{"malformed json", `{"msg":"token request failed","status":401`, 1},
		{"inbound kv", "operation=acquire_token direction=inbound status=401", 0},
		{"access log", `10.0.0.1 - - "POST /oauth/token HTTP/1.1" 401 12`, 0},
		{"validation", "invalid bearer token status=401", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := observe(read("app", investigation.RecencyCurrent), tc.record)
			if len(got.Observations) != 0 || got.Omitted != tc.omitted {
				t.Fatalf("observations %+v omitted %d", got.Observations, got.Omitted)
			}
		})
	}
}

// A kubelet probe failure is cluster evidence, never a log observation, and
// an inbound or undirected 404 is no outbound route failure. Only a request
// the application itself reports as outbound reaches DiagnoseRoute.
func TestObserveProbeAndOutbound404(t *testing.T) {
	probe := []string{
		"Liveness probe failed: HTTP probe failed with statuscode: 404",
		`10.0.0.1 - - "GET /this-path-does-not-exist HTTP/1.1" 404 19 "-" "kube-probe/1.30"`,
		"method=GET route=/this-path-does-not-exist status=404",
		"direction=inbound method=GET route=/this-path-does-not-exist status=404",
		`{"method":"GET","route":"/this-path-does-not-exist","status":404,"user_agent":"kube-probe/1.30"}`,
	}
	got := observe(read("app", investigation.RecencyCurrent), probe...)
	for _, o := range got.Observations {
		if o.Detail.Outbound {
			t.Fatalf("probe or inbound request became outbound: %+v", o)
		}
	}
	if _, matched, err := investigation.DiagnoseRoute(diagnosisCase(got.Observations...)); err != nil || matched {
		t.Fatalf("route diagnosis from probe evidence: matched %v err %v", matched, err)
	}

	got = observe(read("app", investigation.RecencyCurrent),
		"ERROR operation=list_items direction=outbound dependency=catalog method=GET route=/v1/items/123?x=1 status=404")
	if len(got.Observations) != 1 {
		t.Fatalf("observations %+v", got.Observations)
	}
	d := got.Observations[0].Detail
	if !d.Outbound || d.Dependency != "catalog" || d.Method != "GET" || d.Path != "/v1/items/[redacted]" {
		t.Fatalf("detail %+v", d)
	}
	r, matched, err := investigation.DiagnoseRoute(diagnosisCase(got.Observations...))
	if err != nil || !matched || r.Outcome != investigation.OutcomePartial {
		t.Fatalf("matched %v err %v outcome %s", matched, err, r.Outcome)
	}
}

// Free text and unknown formats yield nothing: a word such as error, failed
// or exception, or a severity marker alone, is no failure. Exception traces
// are read by structure (failure_test.go).
func TestObserveUnknownFormats(t *testing.T) {
	got := observe(read("app", investigation.RecencyPrevious),
		"the error budget is fine; nothing failed",
		"ERROR",
		"INFO Adding a subscriber to the error-channel",
		"exception handling enabled for ExampleErrorSink",
		"WARN Timed out waiting for executor to terminate",
		"ERROR Application run failed",
		"<<<binary \x00\x01\x02>>>",
		"status=abc operation=acquire_token",
		"fatal",
	)
	if len(got.Observations) != 0 || got.Lines != 9 {
		t.Fatalf("observations %+v lines %d", got.Observations, got.Lines)
	}
	for _, rule := range []func(investigation.Case) (investigation.Result, bool, error){
		investigation.DiagnoseToken, investigation.DiagnoseRoute, investigation.DiagnoseVolume} {
		if _, matched, err := rule(diagnosisCase()); err != nil || matched {
			t.Fatalf("matched %v err %v", matched, err)
		}
	}
}

func TestObserveEmptyAndTruncated(t *testing.T) {
	r := read("app", investigation.RecencyCurrent)
	if got := Observe(nil, r); got.Lines != 0 || len(got.Observations) != 0 || got.Omitted != 0 {
		t.Fatalf("empty read %+v", got)
	}
	failure := "operation=acquire_token status=401"
	complete := stamp(1, failure) + stamp(2, failure)
	cut := complete[:len(complete)-10]
	r.Truncated = true
	if got := Observe([]byte(cut), r); len(got.Observations) != 1 || got.Omitted != 1 || got.Lines != 1 {
		t.Fatalf("truncated read %+v", got)
	}
	r.Truncated = false
	if got := Observe([]byte(strings.TrimSuffix(complete, "\n")), r); len(got.Observations) != 2 || got.Omitted != 0 {
		t.Fatalf("read without a final newline %+v", got)
	}
	long := stamp(3, failure+" pad="+strings.Repeat("x", MaxRecord))
	if got := Observe([]byte(long+stamp(4, failure)), r); len(got.Observations) != 1 || got.Omitted != 1 {
		t.Fatalf("over-long line %+v", got)
	}
}

// Observations keep line order and the newest beyond the cap, and a line time
// is used only when it is a kubelet time at or before collection.
func TestObserveOrderingAndTime(t *testing.T) {
	var records []string
	for i := range MaxObservations + 8 {
		records = append(records, "operation=acquire_token status=401 dependency=dep-"+strconv.Itoa(i))
	}
	got := observe(read("app", investigation.RecencyCurrent), records...)
	if len(got.Observations) != MaxObservations || got.Omitted != 8 || got.Recognized != MaxObservations+8 {
		t.Fatalf("kept %d omitted %d recognized %d", len(got.Observations), got.Omitted, got.Recognized)
	}
	if first := got.Observations[0]; first.Detail.Dependency != "dep-8" || first.ID != "log1.9" {
		t.Fatalf("oldest kept %+v", first)
	}
	for i := 1; i < len(got.Observations); i++ {
		if !got.Observations[i].EvidenceAt.After(got.Observations[i-1].EvidenceAt) {
			t.Fatal("observations out of line order")
		}
	}

	r := read("app", investigation.RecencyCurrent)
	r.CollectedAt = t0.Add(30 * time.Second)
	data := "operation=acquire_token status=401\n" + stamp(60, "operation=acquire_token status=401")
	got = Observe([]byte(data), r)
	if len(got.Observations) != 2 || got.Undated != 2 || !got.Observations[0].EvidenceAt.IsZero() ||
		!got.Observations[1].EvidenceAt.IsZero() {
		t.Fatalf("undated and future lines %+v", got)
	}
}

// Every observation is bound to the read's target: cluster, namespace,
// workload, pod, container and run are copied, never inferred, so reads of
// different targets cannot mix.
func TestObserveBindsTarget(t *testing.T) {
	r := read("token-init", investigation.RecencyPrevious)
	got := observe(r, "operation=acquire_token status=401")
	if got.Observations[0].Target != r.Target || !slices.Equal(got.Observations[0].Support, []string{"log1"}) {
		t.Fatalf("target %+v", got.Observations[0].Target)
	}
	other := r
	other.Target.Cluster = "lab-b"
	foreign := observe(other, "operation=acquire_token status=401").Observations
	if _, _, err := investigation.DiagnoseToken(diagnosisCase(foreign...)); err == nil {
		t.Fatal("a read of another cluster was accepted")
	}
}

// Recognized values pass their allowlists; secrets, IDs, queries and free
// text never reach an observation.
func TestObserveRedaction(t *testing.T) {
	got := observe(read("app", investigation.RecencyCurrent),
		"ERROR operation=acquire_token dependency=sk-"+sentinel+" status=401 token="+sentinel,
		`{"msg":"failed to acquire token","status":401,"client_secret":"`+sentinel+`","url":"https://idp/`+sentinel+`"}`,
		"direction=outbound dependency=catalog method=GET route=/v1/"+sentinel+"/items?key="+sentinel+" status=404",
		"direction=outbound dependency=catalog method=GET route=/customers/"+sentinel+" status=404 detail="+sentinel,
		"operation=acquire_token status=401 detail=invalid_client: client secret expired "+sentinel,
	)
	if len(got.Observations) != 5 {
		t.Fatalf("observations %d", len(got.Observations))
	}
	if dump := fmt.Sprintf("%+v", got); strings.Contains(dump, sentinel) || strings.Contains(strings.ToLower(dump), strings.ToLower(sentinel)) {
		t.Fatal("a sentinel value reached an observation")
	}
	if got.Observations[0].Detail.Dependency != "" || got.Observations[2].Detail.Path != "" ||
		got.Observations[3].Detail.Path != "/customers/[redacted]" || got.Observations[4].Detail.Expiry != investigation.ExpiryReported {
		t.Fatalf("details %+v", got.Observations)
	}
}

// The package interprets bytes it is given and reaches nothing else: no
// network, provider, Kubernetes client, file system or settings.
func TestPackageImports(t *testing.T) {
	allowed := []string{"bufio", "bytes", "cmp", "context", "encoding/json", "errors", "hash/maphash", "io", "maps", "regexp", "slices", "strconv", "strings", "time",
		"unicode", "unicode/utf8",
		"github.com/opscart/opscart-k8s-watcher/pkg/investigation"}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if path, _ := strconv.Unquote(imp.Path.Value); !slices.Contains(allowed, path) {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}
