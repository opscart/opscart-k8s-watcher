package logsignal

import (
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Requests in a log say what the application did with them: rejected the
// kubelet's probe, rejected a client as designed, or went on serving.

func probedRead(path string) Read {
	r := read("app", investigation.RecencyPrevious)
	r.PodIP, r.MetricsPath, r.Ending = "10.0.0.29", "/metrics", EndingStopped
	r.Probes = []Probe{{Kind: investigation.ProbeLiveness, Path: path, Port: "80"}}
	return r
}

func codes(reading Reading, code investigation.Code) []investigation.Observation {
	var out []investigation.Observation
	for _, o := range reading.Observations {
		if o.Code == code {
			out = append(out, o)
		}
	}
	return out
}

func TestProbeRequestLogged(t *testing.T) {
	const nginxError = `2026/12/25 17:17:40 [error] 31#31: *1 open() "/usr/share/nginx/html/live" failed (2: No such file or directory), client: 10.0.0.1, server: localhost, request: "GET /live HTTP/1.1", host: "10.0.0.29:80"`
	const access = `10.0.0.1 - - [25/Dec/2026:17:17:40 +0000] "GET /live HTTP/1.1" 404 153 "-" "kube-probe/1.33" "-"`
	for name, tc := range map[string]struct {
		path     string
		records  []string
		status   int // of the one expected probe observation, -1 for none
		count    int
		failures int
	}{
		"error and access record of one request": {"/live", []string{nginxError, access}, 404, 1, 0},
		"error record alone":                     {"/live", []string{nginxError}, 0, 1, 0},
		"another path":                           {"/ready", []string{nginxError}, -1, 0, 1},
		"another port of the pod": {"/live", []string{
			`2026/12/25 17:17:40 [error] 31#31: *1 open() "/usr/share/nginx/html/live" failed (2: No such file or directory), client: 10.0.0.9, server: localhost, request: "GET /live HTTP/1.1", host: "10.0.0.29:8081"`}, -1, 0, 1},
		"served request":              {"/live", []string{`10.0.0.1 - - [25/Dec/2026:17:17:40 +0000] "GET /live HTTP/1.1" 200 15 "-" "kube-probe/1.33" "-"`}, -1, 0, 0},
		"root from any client":        {"/", []string{`10.0.0.9 - - [25/Dec/2026:17:17:40 +0000] "GET / HTTP/1.1" 404 153 "-" "curl/8.5" "-"`}, -1, 0, 0},
		"root from the kubelet":       {"/", []string{`10.0.0.1 - - [25/Dec/2026:17:17:40 +0000] "GET / HTTP/1.1" 404 153 "-" "kube-probe/1.33" "-"`}, 404, 1, 0},
		"failure behind the endpoint": {"/live", []string{"ERROR GET /live 503: database refused connection"}, -1, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			got := observe(probedRead(tc.path), tc.records...)
			probes := codes(got, investigation.CodeProbeRequestLogged)
			if tc.status < 0 {
				if len(probes) != 0 {
					t.Errorf("probe requests %+v", probes)
				}
			} else if len(probes) != 1 || probes[0].Status != tc.status || probes[0].Detail.Count != tc.count || probes[0].Detail.Path != tc.path {
				t.Errorf("probe requests %+v", probes)
			}
			if f := codes(got, investigation.CodeApplicationFailure); len(f) != tc.failures {
				t.Errorf("failures %+v", f)
			}
		})
	}
	// Without a configured probe the same record is what it always was.
	if f := codes(observe(read("app", investigation.RecencyPrevious), nginxError), investigation.CodeApplicationFailure); len(f) != 1 {
		t.Errorf("failures without a probe %+v", f)
	}
}

// Another client's request to the probed path says nothing about the probe. A
// record that shows neither a method nor an agent is matched by its path.
func TestProbeRequestClient(t *testing.T) {
	access := func(request, tail string) string {
		return `10.0.0.1 - - [25/Dec/2026:17:17:40 +0000] "` + request + ` HTTP/1.1" 404 153` + tail
	}
	nginx := func(request string) string {
		return `2026/12/25 17:17:40 [error] 31#31: *1 open() "/usr/share/nginx/html/live" failed (2: No such file or directory), client: 10.0.0.1, server: localhost, request: "` +
			request + ` HTTP/1.1", host: "10.0.0.29:80"`
	}
	for name, tc := range map[string]struct {
		record string
		custom bool // the probe's headers set a User-Agent
		want   bool
	}{
		"kubelet":                         {access("GET /live", ` "-" "kube-probe/1.35" "-"`), false, true},
		"curl":                            {access("GET /live", ` "-" "curl/8.5" "-"`), false, false},
		"curl, unquoted":                  {"GET /live curl/8.5 404", false, false},
		"curl, probe with its own agent":  {access("GET /live", ` "-" "curl/8.5" "-"`), true, true},
		"browser":                         {access("GET /live", ` "https://shop.example/" "Mozilla/5.0 (X11; Linux x86_64)"`), false, false},
		"agent as the only field":         {access("GET /live", ` "curl/8.5"`), false, false},
		"kubelet in another field":        {access("GET /live", ` "10.0.0.29" "-" "kube-probe/1.35"`), false, true},
		"named agent field":               {access("GET /live", ` user_agent="curl/8.5"`), false, false},
		"no agent sent":                   {access("GET /live", ` "-" "-"`), false, true},
		"no agent logged":                 {access("GET /live", ""), false, true},
		"POST":                            {"ERROR POST /live 404", false, false},
		"POST from the kubelet's agent":   {access("POST /live", ` "-" "kube-probe/1.35" "-"`), false, false},
		"POST, probe with its own agent":  {access("POST /live", ` "-" "curl/8.5" "-"`), true, false},
		"HEAD":                            {access("HEAD /live", ` "-" "-"`), false, false},
		"a method the reader has no name": {access("PROPFIND /live", ` "-" "-"`), false, false},
		"error record of a GET":           {nginx("GET /live"), false, true},
		"error record of a POST":          {nginx("POST /live"), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := probedRead("/live")
			r.Probes[0].CustomAgent = tc.custom
			if got := codes(observe(r, tc.record), investigation.CodeProbeRequestLogged); (len(got) == 1) != tc.want {
				t.Errorf("probe requests %+v, want %v", got, tc.want)
			}
		})
	}
	// The path of an error record that is not the probe's stays a failure.
	if f := codes(observe(probedRead("/live"), nginx("POST /live")), investigation.CodeApplicationFailure); len(f) != 1 {
		t.Errorf("failures %+v", f)
	}
}

// A served request is ordinary work, so an earlier failure did not stop the
// application. A probe, a metrics scrape or a rejected request shows nothing.
func TestServedRequestIsWork(t *testing.T) {
	for name, tc := range map[string]struct {
		request string
		want    bool
	}{
		"served":         {"INFO GET /v1/orders/7 200 12ms", true},
		"redirected":     {"INFO GET /v1/orders/7 302 12ms", true},
		"server error":   {"INFO GET /v1/orders/7 500 12ms", false},
		"probe":          {"INFO GET /live 200 1ms", false},
		"metrics scrape": {"INFO GET /metrics 200 1ms", false},
	} {
		t.Run(name, func(t *testing.T) {
			got := codes(observe(probedRead("/live"), "ERROR could not send metrics to statsd.monitoring:8125: connection refused",
				tc.request, tc.request, "RuntimeError: connection pool exhausted: 10 of 10 in use"), investigation.CodeApplicationFailure)
			if len(got) == 0 || got[0].Detail.Failure.Continued != tc.want {
				t.Errorf("continued, want %v: %+v", tc.want, got)
			}
		})
	}
}

// A ready application's own account of a request it rejected is handled. The
// marker lowers a failure and never creates one.
func TestHandledResponse(t *testing.T) {
	const rejected = "ERROR c.e.web.ErrorHandler - Resource not found: order 1001 (returned 404)"
	for name, tc := range map[string]struct {
		ending Ending
		record string
		want   investigation.FailureDisposition
	}{
		"client error answered":   {EndingHealthy, rejected, investigation.DispositionHandled},
		"handled exception":       {EndingUnready, "ERROR Handled exception: OrderNotFoundException: order 1001 not found", investigation.DispositionHandled},
		"container not ready":     {EndingUnready, rejected, ""},
		"container failed":        {EndingFailed, rejected, ""},
		"a dependency's response": {EndingHealthy, "ERROR Failed to call inventory (returned 404)", ""},
		"server error":            {EndingHealthy, "ERROR c.e.web.ErrorHandler - Resource not found: order 1001 (returned 503)", ""},
		"unhandled":               {EndingHealthy, "ERROR Unhandled exception: order 1001 not found (returned 404)", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := read("app", investigation.RecencyCurrent)
			r.Ending = tc.ending
			got := codes(observe(r, tc.record), investigation.CodeApplicationFailure)
			if len(got) != 1 || (got[0].Detail.Failure.Disposition == investigation.DispositionHandled) != (tc.want != "") {
				t.Errorf("want disposition %q: %+v", tc.want, got)
			}
		})
	}
	r := read("app", investigation.RecencyCurrent)
	r.Ending = EndingHealthy
	for _, record := range []string{"INFO Handled exception for order 1001", "INFO GET /v1/orders/1001 404 3ms", "INFO request rejected (returned 404)"} {
		if got := codes(observe(r, record), investigation.CodeApplicationFailure); len(got) != 0 {
			t.Errorf("%q became a failure: %+v", record, got)
		}
	}
}

// The runtime's frame proves an environment lookup; the message can state
// one; a key alone is a key of anything.
func TestEnvironmentKey(t *testing.T) {
	trace := func(frame, last string) []string {
		return []string{"INFO starting", "Traceback (most recent call last):", `  File "/app/main.py", line 4, in <module>`, frame, last}
	}
	const osFrame = `  File "<frozen os>", line 715, in __getitem__`
	for name, tc := range map[string]struct {
		records []string
		key     string
		lookup  investigation.KeyLookup
	}{
		"runtime frame":        {trace(osFrame, "KeyError: 'KAFKA_BROKERS'"), "KAFKA_BROKERS", investigation.LookupRuntime},
		"library frame":        {trace(`  File "/usr/local/lib/python3.12/os.py", line 685, in __getitem__`, "KeyError: 'KAFKA_BROKERS'"), "KAFKA_BROKERS", investigation.LookupRuntime},
		"stated":               {[]string{"INFO starting", "ERROR KAFKA_BROKERS is not set in the environment"}, "KAFKA_BROKERS", investigation.LookupStated},
		"key of another map":   {trace(`    order = body["ORDER_ID"]`, "KeyError: 'ORDER_ID'"), "", ""},
		"the environment prod": {[]string{"INFO starting", "ERROR ORDER_TABLE is missing in environment prod"}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := read("app", investigation.RecencyPrevious)
			r.Ending = EndingFailed
			got := codes(observe(r, tc.records...), investigation.CodeApplicationFailure)
			if len(got) != 1 || got[0].Detail.Failure.Lookup != tc.lookup || tc.lookup != "" && got[0].Detail.Key != tc.key {
				t.Errorf("want %q %q: %+v", tc.key, tc.lookup, got)
			}
		})
	}
}
