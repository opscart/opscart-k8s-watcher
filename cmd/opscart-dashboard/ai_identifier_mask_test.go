package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func TestPartialAddress(t *testing.T) {
	for value, want := range map[string]string{
		"10.108.209.224": "10.108.x.x", "10.0.0.0": "10.0.x.x", "10.255.255.255": "10.255.x.x", "9.255.255.255": "", "11.0.0.0": "",
		"172.16.0.0": "172.16.x.x", "172.16.35.120": "172.16.x.x", "172.31.255.255": "172.31.x.x", "172.15.255.255": "", "172.32.0.0": "",
		"192.168.10.45": "192.168.x.x", "192.167.255.255": "", "192.169.0.0": "", "203.0.113.9": "", "127.0.0.1": "", "169.254.1.1": "", "100.64.0.1": "",
		"2001:db8::1": "", "fd00::1": "", "::ffff:10.1.2.3": "", "10.1.2": "", "010.1.2.3": "", "10.1.2.3/8": "", "orders-db": "",
	} {
		if got := partialAddress(value); got != want {
			t.Errorf("%s: %q, want %q", value, got, want)
		}
	}
}

func TestPartialLogin(t *testing.T) {
	for name, want := range map[string]string{
		"devuser": "dev***", "devadmin": "dev***", "billingadmin": "bil***", "app": "a**", "sa": "s**", "root": "ro***", "admin": "ad***",
		"orders_ro": "ord***", "app01": "ap***", "reportsvc": "rep***",
		// People, customers and anything that is not surely a role.
		"a": "", "alice": "", "john.smith": "", "jsmith": "", "alice_admin": "", "adminalice": "", "acme_app": "", "acmeadmin": "", "rosa": "", "sally": "",
		"devuser4815162342": "", "CORP\\devuser": "", "dev user": "", "": "",
	} {
		if got := partialLogin(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func balancedPolicy(m *identifierMasks, scope string) externalPolicy {
	p := testPolicy("orders-db")
	p.scope, p.masks = scope, m
	return p
}

func balancedLine(p externalPolicy, line string) string {
	return p.masks.render(p.scope, sentLine(p, line))
}

func TestBalancedExcerpt(t *testing.T) {
	for _, tc := range []struct{ name, line, want string }{
		{"postgres login", `psql: error: connection to server at "orders-db" (10.111.43.219), port 5432 failed: FATAL:  password authentication failed for user "devuser"`,
			`psql: error: connection to server at "orders-db" (10.111.x.x [IP-1]), port 5432 failed: FATAL:  password authentication failed for user "dev*** [USER-1]"`},
		{"port", `ERROR redis: dial tcp 10.108.209.224:6379: connect: connection refused`, `ERROR redis: dial tcp 10.108.x.x [IP-1]:6379: connect: connection refused`},
		{"shared prefix and repeats", `ERROR 10.1.2.3:80 and 10.1.9.9:80 refused, 10.1.2.3:80 again`, `ERROR 10.1.x.x [IP-1]:80 and 10.1.x.x [IP-2]:80 refused, 10.1.x.x [IP-1]:80 again`},
		{"network boundaries", `ERROR cannot reach 172.15.0.1, 172.16.0.1, 172.31.255.255, 172.32.0.1`, `ERROR cannot reach [IP-1], 172.16.x.x [IP-2], 172.31.x.x [IP-3], [IP-4]`},
		{"public and ipv6", `ERROR dial tcp 203.0.113.9:443: i/o timeout from [2001:db8::1]:443`, `ERROR dial tcp [IP-1]:443: i/o timeout from [IP-2]:443`},
		{"address in a url", `ERROR GET http://10.1.2.3:8080/health returned 503`, `ERROR GET http://10.1.x.x [IP-1]:8080/health returned 503`},
		{"person", `ERROR password authentication failed for user "alice"`, `ERROR password authentication failed for user "[USER-1]"`},
		{"no login failure", `ERROR cannot rename user "devuser"`, `ERROR cannot rename user "[USER-1]"`},
		{"home directory", `ERROR cannot open /home/devuser/data: permission denied`, `ERROR cannot open /home/[USER-1]/data: permission denied`},
		{"login and home directory", `ERROR login failed for user "app": cannot open /home/app/data`, `ERROR login failed for user "a** [USER-1]": cannot open /home/[USER-1]/data`},
		{"unverified host", `ERROR connection to ledger-db:5432 refused`, `ERROR connection to [HOST]:5432 refused`},
		{"mysql", `ERROR 1045 (28000): Access denied for user 'app'@'10.1.2.3' (using password: YES)`, `ERROR 1045 (28000): Access denied for user 'a** [USER-1]'@'10.1.x.x [IP-1]' (using password: YES)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := aliasEnd.ReplaceAllString(balancedLine(balancedPolicy(newIdentifierMasks(), "a"), tc.line), "]")
			if got != tc.want {
				t.Errorf("sent %q\nwant %q", got, tc.want)
			}
		})
	}
}

// Balanced shows nothing of a login that the log also gives as a password,
// also when an earlier excerpt of the investigation showed part of it.
func TestLoginThatIsAPassword(t *testing.T) {
	p := balancedPolicy(newIdentifierMasks(), "a")
	if got := balancedLine(p, `ERROR password authentication failed for user "admin"`); !strings.Contains(got, "ad*** [USER-1]") {
		t.Fatal(got)
	}
	if got := balancedLine(p, `ERROR password authentication failed for user "admin" password=admin`); !strings.Contains(got, `"[USER-1]"`) || strings.Contains(got, "ad*") {
		t.Error(got)
	}
}

// The laboratory scenarios in Balanced mode. S1 and S5 hold nothing to mask.
func TestBalancedLaboratoryScenarios(t *testing.T) {
	for line, want := range map[string]string{
		`GET /this-path-does-not-exist`: `GET /this-path-does-not-exist`,
		`HTTP 404`:                      `HTTP 404`,
		`Liveness probe failure`:        `Liveness probe failure`,
		`Liveness probe failed: HTTP probe failed with statuscode: 404`:                                                                         `Liveness probe failed: HTTP probe failed with statuscode: 404`,
		`Failed to load signing certificate: /certs/tls.crt not found`:                                                                          `Failed to load signing certificate: /certs/tls.crt not found`,
		`connect ECONNREFUSED 10.108.209.224:6379`:                                                                                              `connect ECONNREFUSED 10.108.x.x [IP-1]:6379`,
		`psql: error: connection to server "orders-db" (10.111.43.219), port 5432 failed: FATAL: password authentication failed for user "app"`: `psql: error: connection to server "orders-db" (10.111.x.x [IP-1]), port 5432 failed: FATAL: password authentication failed for user "a** [USER-1]"`,
	} {
		if got := balancedLine(balancedPolicy(newIdentifierMasks(), "a"), line); got != want {
			t.Errorf("sent %q\nwant %q", got, want)
		}
	}
}

// Each investigation numbers its own identifiers, keeps the numbers across
// previews, and forgets the oldest investigation first.
func TestMasksPerInvestigation(t *testing.T) {
	m := newIdentifierMasks()
	first, second := balancedPolicy(m, "a"), balancedPolicy(m, "b")
	balancedLine(first, "ERROR 10.1.2.3 refused")
	if got := balancedLine(second, "ERROR 10.1.9.9 refused, 10.1.2.3 refused"); got != "ERROR 10.1.x.x [IP-1] refused, 10.1.x.x [IP-2] refused" {
		t.Error(got)
	}
	if got := balancedLine(first, "ERROR 10.1.9.9 refused, 10.1.2.3 refused"); got != "ERROR 10.1.x.x [IP-2] refused, 10.1.x.x [IP-1] refused" {
		t.Error(got)
	}
	alias := first.alias("IP", "10.1.2.3")
	if got := m.render("b", alias); got != alias {
		t.Errorf("another investigation resolved %s", got)
	}
	if dump := fmt.Sprintf("%+v %+v", *m.scopes["a"], *m.scopes["b"]); strings.Contains(dump, "10.1.2.3") {
		t.Error("an original address is held")
	}
	for i := range maxMaskScopes {
		m.note(fmt.Sprint(i), alias, "")
	}
	if got := m.render("a", alias); got != alias || len(m.scopes) != maxMaskScopes {
		t.Errorf("%s, %d investigations", got, len(m.scopes))
	}
	for i := range 2 * maxMasks {
		first.alias("IP", fmt.Sprintf("10.2.%d.%d", i/250, i%250))
	}
	if n := len(m.scopes["a"].partial); n > maxMasks {
		t.Errorf("%d identifiers held", n)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { balancedLine(balancedPolicy(m, "c"), "ERROR 10.1.9.9 refused, 10.1.2.3 refused") })
	}
	wg.Wait()
}

const balancedLog = `ERROR connection to server at "orders-db" (10.111.43.219), port 5432 failed: FATAL:  password authentication failed for user "devuser" password=marmot`

// wireHarness previews and approves against a loopback provider.
func wireHarness(t *testing.T, mode aianalysis.DisclosureMode, log string) (*evidenceHarness, *[]string) {
	t.Helper()
	var sent []string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = append(sent, string(body))
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(sink.Close)
	h := newEvidenceHarness(t, stampedLog(log))
	h.srv.aiProvider = previewProvider(t, sink.URL+"/v1", "fixture")
	h.srv.disclosureMode = mode
	h.srv.states["prod"].scan.serviceNames = map[string][]string{"payments": {"orders-db"}, "prod": {"orders-db"}}
	return h, &sent
}

func TestDisclosureModesOnTheWire(t *testing.T) {
	for _, tc := range []struct {
		mode         aianalysis.DisclosureMode
		want, absent []string
	}{
		{aianalysis.DisclosureStrict, []string{"([IP_", `[USER_`, "port 5432 failed", "password=[REDACTED]"}, []string{"10.111", "x.x", "dev***"}},
		{aianalysis.DisclosureBalanced, []string{"(10.111.x.x [IP-1])", "dev*** [USER-1]", "port 5432 failed", "password=[REDACTED]"}, []string{"[IP_", "[USER_"}},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			h, sent := wireHarness(t, tc.mode, balancedLog)
			p, again := h.preview(t), h.preview(t)
			if p.Disclosure.Body != again.Disclosure.Body {
				t.Fatal("two previews of one state differ")
			}
			if len(*sent) != 0 {
				t.Fatal("a preview was sent")
			}
			h.investigate(p.SnapshotID)
			if len(*sent) != 1 || (*sent)[0] != p.Disclosure.Body {
				t.Fatalf("%d requests; the approved body was not sent unchanged", len(*sent))
			}
			body := (*sent)[0]
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("lacks %q in %v", want, previewDetails(p.Items))
				}
			}
			for _, absent := range append(tc.absent, "10.111.43.219", "43.219", "devuser", "marmot") {
				if strings.Contains(body, absent) {
					t.Errorf("sends %q", absent)
				}
			}
		})
	}
}

// An approval and a result belong to the mode they were made in.
func TestDisclosureModeChange(t *testing.T) {
	for _, change := range [][2]aianalysis.DisclosureMode{{aianalysis.DisclosureStrict, aianalysis.DisclosureBalanced}, {aianalysis.DisclosureBalanced, aianalysis.DisclosureStrict}} {
		t.Run(change[0].String()+" to "+change[1].String(), func(t *testing.T) {
			h := newEvidenceHarness(t, stampedLog(balancedLog))
			h.srv.disclosureMode = change[0]
			pending := h.preview(t)
			h.srv.disclosureMode = change[1]
			if rec := h.investigate(pending.SnapshotID); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "evidence_preview_expired") || h.provider.callCount() != 0 {
				t.Fatalf("approval survived: %d %s", rec.Code, rec.Body.String())
			}
			h.srv.disclosureMode = change[0]
			if rec := h.investigate(h.preview(t).SnapshotID); rec.Code != http.StatusOK {
				t.Fatalf("%d %s", rec.Code, rec.Body.String())
			}
			shown := func() bool {
				return h.srv.buildInvestigationAIPageData(h.srv.states["prod"].scan, "prod", h.selector, "").Result != nil
			}
			if !shown() {
				t.Fatal("no result in its own mode")
			}
			h.srv.disclosureMode = change[1]
			if shown() {
				t.Fatal("the result is shown under the other mode")
			}
		})
	}
}

func TestDisclosureModeChangeStopsRefinement(t *testing.T) {
	scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv, _, _ := newAILogSignalsTestServer("prod", scan, db, provider, pod)
	sel := collectWarRoomAISelections(scan, "prod", db)[0].Selector
	p := decodePreviewResponse(t, aiFormPost(t, srv.handleAILogSignalsPreview, "/api/investigation/ai/log-signals/preview?cluster=prod", url.Values{"issue": {sel}}, "http://example.com"))
	if !p.CanRefine {
		t.Fatal("no refinement to approve")
	}
	srv.disclosureMode = aianalysis.DisclosureBalanced
	rec := aiFormPost(t, srv.handleAIRefine, "/api/investigation/ai/refine?cluster=prod", refineForm(sel, p.PreviewID), "http://example.com")
	if rec.Code != http.StatusConflict || provider.callCount() != 0 {
		t.Fatalf("%d after %d calls", rec.Code, provider.callCount())
	}
}

// The local reading of a log does not depend on the mode and names nothing
// by an alias.
func TestDisclosureModeLeavesLocalEvidence(t *testing.T) {
	clock := regexp.MustCompile(`\d{2}:\d{2}:\d{2}(\.\d+)?`) // each analysis reads the time anew
	var before string
	for _, mode := range []aianalysis.DisclosureMode{aianalysis.DisclosureStrict, aianalysis.DisclosureBalanced} {
		h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
		h.srv.disclosureMode = mode
		h.srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: []byte(stampedLog("ERROR cannot connect to broker.example.test:5672 (10.111.43.219)"))}, func(bool) { h.reads++ })
		text := h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "").Body.String()
		text = clock.ReplaceAllString(text, "00:00:00")
		if before == "" {
			before = text
		}
		if text != before || strings.Contains(text, "[IP") || strings.Contains(text, "x.x") {
			t.Errorf("%s: %s", mode, text)
		}
	}
	data, _ := json.Marshal(before)
	if !strings.Contains(string(data), "10.111.43.219") {
		t.Errorf("the local answer lost the address: %s", before)
	}
}

// An answer that refers to a masked identifier as it was sent is accepted
// and shown as the provider wrote it.
func TestAnswerNamesMaskedIdentifiers(t *testing.T) {
	const action = `Check the password of dev*** [USER-1] on the database at 10.111.x.x [IP-1]`
	decided := ai01Decision(action)
	sink := &ai01Provider{script: []func([]int) (int, string){func(ids []int) (int, string) {
		status, body := decided(ids)
		return status, strings.NewReplacer("The trace container raised TypeError at check.py line 3 because a required value was None.",
			`The server orders-db at 10.111.x.x [IP-1] refused the password of dev*** [USER-1].`,
			"runs past check.py line 3 without a TypeError", "connects to orders-db without this error").Replace(body)
	}}}
	srv, sel := ai01Server(t, sink)
	srv.logTransmission, srv.disclosureMode = aianalysis.LogTransmissionExcerpts, aianalysis.DisclosureBalanced
	srv.states["opscart"].scan.serviceNames = map[string][]string{traceLabNS: {"orders-db"}}
	srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: []byte(stampedLog(balancedLog))}, func(bool) {})
	rec := aiFormPost(t, srv.handleEvidencePreview, evidencePreviewEndpoint("opscart"), url.Values{"issue": {sel}, "container": {"trace"}, "run": {"current"}}, "http://example.com")
	var preview evidencePreviewResponse
	if json.Unmarshal(rec.Body.Bytes(), &preview) != nil || !strings.Contains(preview.Disclosure.Body, "[USER-1]") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	sent := aiFormPost(t, srv.handleWarRoomAIAnalysis, warRoomAIEndpoint("opscart"), url.Values{"issue": {sel}, "snapshot": {preview.SnapshotID}}, "http://example.com")
	if sent.Code != http.StatusOK || len(sink.bodies) != 1 || sink.bodies[0] != preview.Disclosure.Body {
		t.Fatalf("%d after %d requests: %s", sent.Code, len(sink.bodies), sent.Body.String())
	}
	if page := srv.renderInvestigationAI(t, sel); !strings.Contains(page, "dev*** [USER-1]") || !strings.Contains(page, "10.111.x.x [IP-1]") {
		t.Error("the answer lost its identifiers")
	}
}
