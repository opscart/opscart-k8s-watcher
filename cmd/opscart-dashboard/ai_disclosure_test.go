package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestExternalNamesAndAliases(t *testing.T) {
	scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
	pod.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{
		{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "vault-west"}}},
		{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "checkout-settings"}}},
	}
	h := newEvidenceHarnessFor(t, scan, db, pod, stampedLog("panic: failed to reach cache.example.test:443 from 192.0.2.40"))
	a, b := h.preview(t), h.preview(t)
	if a.Disclosure.Body != b.Disclosure.Body || a.SnapshotID == b.SnapshotID {
		t.Fatal("aliases must be stable across independent previews")
	}
	for _, sensitive := range []string{"vault-west", "cache.example.test", "192.0.2.40", `"cluster":"prod"`} {
		if strings.Contains(a.Disclosure.Body, sensitive) {
			t.Errorf("disclosed %s", sensitive)
		}
	}
	for _, safe := range []string{"[CLUSTER_", "[HOST_", "[IP_", "secret_ref=[SECRET_", "config_map_ref=checkout-settings", pod.Name, pod.Namespace} {
		if !strings.Contains(a.Disclosure.Body, safe) {
			t.Errorf("missing %s in %s", safe, a.Disclosure.Body)
		}
	}
	if result := h.investigate(a.SnapshotID); result.Code != 200 {
		t.Fatal(result.Body.String())
	}
	entry, ok := h.srv.aiRuntime.cache.latest("prod", h.selector)
	if !ok || entry.BaseCapture.Request.Cluster != "prod" || entry.BaseCapture.Request.ResourceName == "" || entry.BaseCapture.Request.Evidence[0].Details != selectedIssueDetails(entry.BaseCapture.Selection.Issue) {
		t.Fatal("local base capture lost its identity")
	}
	c := entry.BaseCapture
	p := h.srv.investigationPolicy(c)
	c.Request.ReopenCount++
	next := h.srv.investigationPolicy(c)
	if p.alias("CLUSTER", "prod") == next.alias("CLUSTER", "prod") {
		t.Fatal("aliases crossed episode boundary")
	}
	for _, name := range []string{"orders-api", "payments", "worker-5678-abc"} {
		if p.name(name) != name {
			t.Errorf("lost safe name %s", name)
		}
	}
	for _, name := range []string{"tenant-west", "app-id-red", "subscriptionid-blue", "api-key-test", "customer-jane", "172-16-0-1", "node.internal", "192.0.2.10", "client-id-ops", "api-11111111-2222-3333-4444-555555555555", "owner@example.test", "bad; reason=hello"} {
		if strings.Contains(p.name(name), name) {
			t.Errorf("unsafe name %s", name)
		}
	}
}

func TestExternalIdentityScopes(t *testing.T) {
	for _, fixture := range []func(string) (*clusterScan, warRoomAITestStore){warRoomAINodeFixture, warRoomAINamespaceFixture} {
		scan, db := fixture("prod")
		srv := newWarRoomAITestServer([]string{"prod"}, map[string]*clusterScan{"prod": scan}, db, &fakeWarRoomAIProvider{})
		c, err := captureWarRoomAIEvidence(scan, "prod", db, collectWarRoomAISelections(scan, "prod", db)[0])
		if err != nil {
			t.Fatal(err)
		}
		sub, err := srv.prepareAI(c)
		if err != nil {
			t.Fatal(err)
		}
		if c.Selection.Issue.IsNode {
			if !strings.HasPrefix(sub.request.ResourceName, "[NODE_") || strings.Contains(sub.disclosure.Body, c.Request.ResourceName) {
				t.Fatal("node identity disclosed")
			}
		} else if sub.request.ResourceName != c.Request.Namespace || sub.request.Namespace != c.Request.Namespace {
			t.Fatal("safe namespace lost")
		}
		if !strings.Contains(sub.request.Evidence[0].Details, "resource_name="+sub.request.ResourceName) {
			t.Fatal("inconsistent identity")
		}
	}
}

func TestExternalCredentialExpiryEvidence(t *testing.T) {
	for _, detail := range []string{"detail=invalid_client: client secret expired", "detail=invalid_client: simulated client secret expired"} {
		line := "operation=acquire_token dependency=mock-identity status=401 " + detail
		p := externalPolicy{protected: make(map[string]string)}
		p.protectIdentifiers(line)
		if got := p.excerpt(line); got != line {
			t.Errorf("changed credential diagnostic: %s", got)
		}
	}
}

func TestExternalExcerptPrivacy(t *testing.T) {
	p := externalPolicy{scope: "episode", protected: map[string]string{}}
	p.protect("west", "CLUSTER")
	p.protect("vault-west", "SECRET")
	body := strings.Join([]string{
		"ERROR dial 192.0.2.5:443 from [2001:db8::1]:443",
		"ERROR retry https://user:pass@192.0.2.5:443/obelisk?token=seed",
		"ERROR broker.example.test retry https://BROKER.example.test/obelisk",
		"ERROR tenant=indigo subscription_id=jade application ID: pretty-blue clientId=acme",
		"ERROR cluster=west vault-west and vault-west secret_ref=vault-west",
		"ERROR AZURE_CLIENT_ID=orchid /subscriptions/marigold",
		"ERROR failed retry for indigo",
		"ERROR customer=alice@example.test phone=555-1234",
		"ERROR full name: Test Person",
		"ERROR user=José password=hidden",
		"ERROR endpoint=例子。测试",
		"ERROR token=synthetic-credential",
		"ERROR \u202eprivate",
		"ERROR tenant=11111111-2222-3333-4444-555555555555",
	}, "\n")
	p.protectIdentifiers(body)
	got := p.excerpt(body)
	for _, canary := range []string{"192.0", "db8", "user:pass", "hidden", "obelisk", "seed", "example", "indigo", "jade", "pretty-blue", "acme", "west", "alice", "555-", "Person", "José", "é", "测试", "synthetic", "private", "11111111", "orchid", "marigold"} {
		if strings.Contains(got, canary) {
			t.Errorf("leak %q in %s", canary, got)
		}
	}
	for _, pair := range [][2]string{{"HOST", "broker.example.test"}, {"IP", "192.0.2.5"}, {"SECRET", "vault-west"}, {"ID", "indigo"}} {
		if strings.Count(got, p.alias(pair[0], pair[1])) != 2 {
			t.Errorf("expected consistent %s aliases in %s", pair[0], got)
		}
	}
}

func TestExternalRepeatedIdentifiers(t *testing.T) {
	for _, tc := range []struct{ label, value, kind, port string }{
		{"tenant_id=", "north_team", "ID", ""},
		{"applicationId=", "app_east_42", "ID", ""},
		{"subscription_id=", "green_plan", "ID", ""},
		{"host=", "cachebox", "HOST", ""},
		{"server=", "db_primary", "HOST", ":5432"},
		{"hostname=", "broker", "HOST", ":5672"},
		{"dial tcp ", "ledger", "HOST", ":8443"},
		{"dial tcp ", "3cache", "HOST", ":6379"},
		{"https://", "billing", "HOST", ":9443"},
		{"host=", "broker.example.test", "HOST", ":443"},
	} {
		t.Run(tc.label+tc.value, func(t *testing.T) {
			body := "Error: retry " + tc.value + "\nCaused by: ConnectionException: " + tc.label + tc.value + tc.port + ". Failed for " + strings.ToUpper(tc.value)
			p := externalPolicy{scope: "episode", protected: map[string]string{}}
			p.protectIdentifiers(body)
			got := p.excerpt(body)
			alias := p.alias(tc.kind, tc.value)
			if strings.Contains(strings.ToLower(got), tc.value) || strings.Count(got, alias) != 3 {
				t.Errorf("inconsistent or disclosed identifier in %q", got)
			}
			if tc.port != "" && tc.label != "https://" && !strings.Contains(got, alias+tc.port) {
				t.Errorf("lost endpoint port in %q", got)
			}
		})
	}
}

const cloudPathFailure = "ERROR /subscriptions/green_plan/resourceGroups/east_team/providers/test\nERROR retry failed for green_plan and east_team"

func TestExternalCloudPathIdentifiers(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		ids        []string
	}{
		{"subscription and resource group", cloudPathFailure, []string{"green_plan", "east_team"}},
		{"tenant and application", "ERROR retry failed for NORTH_TEAM and CACHE_APP\nERROR /TenAnts/North_Team/ApPlications/Cache_App/", []string{"north_team", "cache_app"}},
		{"trailing slash", "ERROR /SUBSCRIPTIONS/Green_Plan/ /resourceGroups/East_Team/\nERROR retry failed for GREEN_PLAN and EAST_TEAM", []string{"green_plan", "east_team"}},
		{"quoted segment", "ERROR /applications/'Cache_App'\nERROR retry failed for cache_app", []string{"cache_app"}},
		{"URL path", "ERROR https://api.example.test/subscriptions/green_plan/resourceGroups/east_team/providers/test\nERROR green_plan and east_team\nERROR GREEN_PLAN and EAST_TEAM", []string{"green_plan", "east_team"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := externalPolicy{scope: "episode", protected: map[string]string{}}
			body := tc.text + "\nERROR failed to open /var/log/worker/data"
			p.protectIdentifiers(body)
			got := p.excerpt(body)
			for _, id := range tc.ids {
				if strings.Contains(strings.ToLower(got), id) || strings.Count(got, p.alias("ID", id)) != 2 {
					t.Errorf("inconsistent alias for %s in %q", id, got)
				}
			}
			if strings.Contains(got, "/providers/test") {
				t.Error("previously withheld provider suffix disclosed")
			}
			if !strings.Contains(got, "/var/log/worker/data") {
				t.Error("unrelated path changed")
			}
		})
	}
}

func TestExternalCloudPathRequest(t *testing.T) {
	for _, tc := range []struct {
		name, text  string
		ids         []string
		occurrences int
	}{
		// The existing local sanitizer already removes both standalone names
		// in this example. Diagnostic words in the other cases survive it.
		{"reported example", cloudPathFailure, []string{"green_plan", "east_team"}, 1},
		{"subscription and resource group", "ERROR /subscriptions/worker_pool/resourceGroups/data_team/providers/test\nERROR retry failed for worker_pool and data_team", []string{"worker_pool", "data_team"}, 2},
		{"tenant and application", "ERROR /Tenants/Cache_Node/Applications/Order_Service/\nERROR retry failed for cache_node and order_service", []string{"cache_node", "order_service"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := stampedLog(tc.text)
			sink := &ai01Provider{script: []func([]int) (int, string){ai01Decision("Check the configured destination.")}}
			srv, sel := ai01Server(t, sink)
			srv.analysisTimeout = localAnalysisTimeout
			h := traceLabHarness{srv: srv}
			srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: []byte(log)}, func(bool) { h.reads++ })
			local := func() string {
				t.Helper()
				view := h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "")
				if view.Code != 200 {
					t.Fatalf("local analysis %d", view.Code)
				}
				return view.Body.String()
			}
			srv.logTransmission = aianalysis.LogTransmissionOff
			before := local()
			contextText := failureContextExcerpt([]byte(log), logFailures{}).Text
			srv.logTransmission = aianalysis.LogTransmissionExcerpts
			form := url.Values{"issue": {sel}, "container": {"trace"}, "run": {"current"}}
			rec := aiFormPost(t, srv.handleEvidencePreview, evidencePreviewEndpoint("opscart"), form, "http://example.com")
			var preview evidencePreviewResponse
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &preview) != nil || preview.SnapshotID == "" || len(sink.bodies) != 0 {
				t.Fatalf("preview failed %d", rec.Code)
			}
			approval := url.Values{"issue": {sel}, "snapshot": {preview.SnapshotID}}
			sent := aiFormPost(t, srv.handleWarRoomAIAnalysis, warRoomAIEndpoint("opscart"), approval, "http://example.com")
			if sent.Code != 200 || len(sink.bodies) != 1 || sink.bodies[0] != preview.Disclosure.Body {
				t.Fatalf("preview and request differed, HTTP %d", sent.Code)
			}
			snapshot, ok := srv.evidenceSnapshots().get(preview.SnapshotID, "opscart", sel)
			if !ok {
				t.Fatal("missing approved snapshot")
			}
			policy := srv.investigationPolicy(warRoomAICapture{Selection: warRoomAISelection{Selector: sel}, Request: snapshot.baseRequest})
			for _, id := range tc.ids {
				if strings.Count(strings.ToLower(contextText), id) != tc.occurrences {
					t.Errorf("local evidence lost %s", id)
				}
				if strings.Count(sink.bodies[0], policy.alias("ID", id)) != tc.occurrences {
					t.Errorf("inconsistent provider alias for %s", id)
				}
				if strings.Contains(strings.ToLower(sink.bodies[0]), id) || strings.Contains(strings.ToLower(rec.Body.String()), id) {
					t.Errorf("disclosed %s", id)
				}
			}
			if local() != before || failureContextExcerpt([]byte(log), logFailures{}).Text != contextText {
				t.Error("local evidence changed")
			}
		})
	}
}

func TestExternalRepeatedIdentifiersAtApproval(t *testing.T) {
	h := newEvidenceHarness(t, stampedLog("org.example.PaymentGatewayException: Unable to create SessionFactory for tenant=acme on broker:5432 retry acme via broker"))
	p := h.preview(t)
	// The earlier credential filter may already withhold the bare tenant.
	if strings.Contains(p.Disclosure.Body, "acme") || strings.Contains(p.Disclosure.Body, "broker") ||
		!strings.Contains(p.Disclosure.Body, "tenant=[ID_") || strings.Count(p.Disclosure.Body, "[HOST_") != 2 {
		t.Fatalf("unexpected projection %v", previewDetails(p.Items))
	}
	if rec := h.investigate(p.SnapshotID); rec.Code != http.StatusOK || h.provider.callCount() != 1 {
		t.Fatalf("approval failed %d", rec.Code)
	}
	if sent, err := json.Marshal(h.provider.lastRequest()); err != nil || string(sent) != p.Disclosure.Body {
		t.Fatal("approved evidence differed from provider request")
	}
}

func TestExternalPreviewAcrossScans(t *testing.T) {
	for _, change := range []string{"elapsed time", "observation", "count", "event identity", "restart"} {
		t.Run(change, func(t *testing.T) {
			scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
			now := scan.report.Timestamp
			ev := &corev1.Event{
				ObjectMeta:     metav1.ObjectMeta{Namespace: pod.Namespace, UID: "event-1"},
				InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: pod.Name, UID: pod.UID},
				Type:           corev1.EventTypeWarning, Reason: "BackOff", Count: 2,
				LastTimestamp: metav1.NewTime(now.Add(-time.Minute)),
			}
			publish := func(at time.Time) {
				scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, []*corev1.Event{ev}, true, true, at)
			}
			publish(now)
			h := newEvidenceHarnessFor(t, scan, db, pod, stampedLog("panic: connection failed"))
			p := h.preview(t)
			if !strings.Contains(p.Disclosure.Body, "age_seconds=60") {
				t.Fatal("missing initial age")
			}
			switch change {
			case "observation":
				ev.LastTimestamp = metav1.NewTime(ev.LastTimestamp.Add(30 * time.Second))
			case "count":
				ev.Count++
			case "event identity":
				ev.UID = "event-2"
			case "restart":
				pod.Status.ContainerStatuses[0].RestartCount++
			}
			publish(now.Add(30 * time.Second))
			rec := h.investigate(p.SnapshotID)
			if h.reads != 1 {
				t.Fatal("approval reread logs")
			}
			if change != "elapsed time" {
				if rec.Code != http.StatusConflict || h.provider.callCount() != 0 {
					t.Fatal("changed evidence retained approval")
				}
				return
			}
			if rec.Code != http.StatusOK || h.provider.callCount() != 1 {
				t.Fatalf("elapsed time invalidated approval (%d)", rec.Code)
			}
			if sent, err := json.Marshal(h.provider.lastRequest()); err != nil || string(sent) != p.Disclosure.Body {
				t.Fatal("rescan changed approved request")
			}
		})
	}
}

func TestExternalRejectsUnrecognizedEvidence(t *testing.T) {
	scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv, _, _ := newAILogSignalsTestServer("prod", scan, db, provider, pod)
	base, err := captureWarRoomAIEvidence(scan, "prod", db, collectWarRoomAISelections(scan, "prod", db)[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*aianalysis.AnalysisRequest){
		func(r *aianalysis.AnalysisRequest) { r.Namespace = "different" },
		func(r *aianalysis.AnalysisRequest) { r.Evidence[0].Details += "; container=spoofed" },
		func(r *aianalysis.AnalysisRequest) { r.Evidence[0].Summary = "user comment" },
		func(r *aianalysis.AnalysisRequest) { r.Evidence[1].Details += "\nprivate note" },
		func(r *aianalysis.AnalysisRequest) { r.Evidence[1].Details = "restart_count=unauthorized" },
		func(r *aianalysis.AnalysisRequest) { r.Evidence[1].Details += "; password=synthetic" },
		func(r *aianalysis.AnalysisRequest) { r.Evidence[1].Type = aianalysis.EvidenceLogExcerpt },
		func(r *aianalysis.AnalysisRequest) { r.Evidence[1].ContainerOutput = true },
	} {
		c := base
		c.Request.Evidence = cloneEvidenceItems(c.Request.Evidence)
		mutate(&c.Request)
		if _, err := srv.prepareAI(c); err == nil {
			t.Error("unrecognized evidence accepted")
		}
	}
	sub, err := srv.prepareAI(base)
	if err != nil {
		t.Fatal(err)
	}
	sub.request.Evidence[0].Details += "; password=synthetic"
	if _, err := srv.analyzeWithPolicy(context.Background(), sub, nil); err == nil || provider.calls != 0 {
		t.Fatal("changed request reached provider")
	}
}

func TestExternalApprovalAndPolicyDrift(t *testing.T) {
	for _, change := range []string{"count", "logs", "policy", "approved body"} {
		t.Run(change, func(t *testing.T) {
			h := newEvidenceHarness(t, stampedLog("panic: dial 192.0.2.1:5432"))
			if rec := h.investigate(""); rec.Code != 409 || h.reads != 0 || h.provider.calls != 0 {
				t.Fatal("unapproved request performed work")
			}
			p := h.preview(t)
			s, ok := h.srv.evidenceSnapshots().get(p.SnapshotID, "prod", h.selector)
			if !ok {
				t.Fatal("missing snapshot")
			}
			if _, err := h.srv.analyzeWithPolicy(context.Background(), s.submission, nil); err == nil {
				t.Fatal("missing approval accepted")
			}
			switch change {
			case "count":
				h.srv.states["prod"].scan.wasteAudit.StalePods[0].RestartCount++
			case "logs":
				h.srv.logsEnabled = false
			case "policy":
				s.submission.policy.version = "expired"
			case "approved body":
				s.submission.disclosure.Body += " "
			}
			if rec := h.investigate(p.SnapshotID); rec.Code != 409 || h.provider.calls != 0 || h.reads != 1 {
				t.Fatalf("unexpected send or read %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestExternalCachedResultPolicy(t *testing.T) {
	h := newEvidenceHarness(t, stampedLog("panic: dial 192.0.2.1:5432"))
	p := h.preview(t)
	if h.investigate(p.SnapshotID).Code != 200 {
		t.Fatal("setup failed")
	}
	h.srv.logTransmission = aianalysis.LogTransmissionOff
	page := h.srv.buildInvestigationAIPageData(h.srv.states["prod"].scan, "prod", h.selector, "")
	if page.Result != nil || h.investigate(p.SnapshotID).Code != 409 {
		t.Fatal("old result or approval survived policy change")
	}
	if h.investigate("").Code != 200 || h.provider.calls != 2 || h.reads != 1 {
		t.Fatal("structured-only generation did not replace the previous result")
	}
}

func TestRefinementDisclosureMatchesWire(t *testing.T) {
	for _, change := range []string{"none", "route", "count", "elapsed time", "new occurrence"} {
		t.Run(change, func(t *testing.T) {
			requests := make(chan string, 2)
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				requests <- string(body)
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer sink.Close()
			scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
			now := scan.report.Timestamp
			observed := now.Add(-time.Minute)
			scan.aiPodEvidence = aiIntegrationEventEvidence(pod, "BackOff", 2, observed, now)
			srv, _, _ := newAILogSignalsTestServer("prod", scan, db, previewProvider(t, sink.URL+"/private", "fixture"), pod)
			sel := collectWarRoomAISelections(scan, "prod", db)[0].Selector
			rec := aiFormPost(t, srv.handleAILogSignalsPreview, "/api/investigation/ai/log-signals/preview?cluster=prod", url.Values{"issue": {sel}}, "http://example.com")
			p := decodePreviewResponse(t, rec)
			if p.Disclosure == nil || !p.CanRefine || len(requests) != 0 || !strings.Contains(p.Disclosure.Body, "log_signals") || strings.Contains(p.Disclosure.Body, "/private") {
				t.Fatalf("missing or invalid disclosure %d", rec.Code)
			}
			switch change {
			case "route":
				srv.aiProvider = previewProvider(t, sink.URL+"/other", "fixture")
			case "count":
				scan.wasteAudit.StalePods[0].RestartCount++
			case "elapsed time":
				scan.aiPodEvidence = aiIntegrationEventEvidence(pod, "BackOff", 2, observed, now.Add(time.Second))
			case "new occurrence":
				scan.aiPodEvidence = aiIntegrationEventEvidence(pod, "BackOff", 2, observed.Add(time.Second), now.Add(time.Second))
			}
			rec = aiFormPost(t, srv.handleAIRefine, "/api/investigation/ai/refine?cluster=prod", refineForm(sel, p.PreviewID), "http://example.com")
			if change != "none" && change != "elapsed time" {
				if rec.Code != 409 || len(requests) != 0 {
					t.Fatalf("drift accepted %d", rec.Code)
				}
			} else if len(requests) != 1 || <-requests != p.Disclosure.Body {
				t.Fatal("preview differed from refinement request")
			}
		})
	}
}

// Scan evidence is local until the operator requests a provider preview.
// The numbered evidence used by a result must still match the provider copy.
func TestLocalScanAndProviderIdentity(t *testing.T) {
	scan, db := warRoomAINodeFixture("prod")
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv := newWarRoomAITestServer([]string{"prod"}, map[string]*clusterScan{"prod": scan}, db, provider)
	sel := collectWarRoomAISelections(scan, "prod", db)[0].Selector
	page := srv.buildInvestigationAIPageData(scan, "prod", sel, "")
	if len(page.CurrentEvidence) == 0 || !strings.Contains(page.CurrentEvidence[0].Details, "resource_name=worker-1") {
		t.Fatal("node was masked in locally prepared scan evidence")
	}
	form := url.Values{"issue": {sel}}
	rec := aiFormPost(t, srv.handleEvidencePreview, evidencePreviewEndpoint("prod"), form, "http://example.com")
	var preview evidencePreviewResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &preview) != nil || len(preview.Items) == 0 || !strings.Contains(preview.Items[0].Details, "resource_name=[NODE_") || strings.Contains(preview.Disclosure.Body, "worker-1") {
		t.Fatalf("unexpected node preview %d", rec.Code)
	}
	form.Set("snapshot", preview.SnapshotID)
	if sent := aiFormPost(t, srv.handleWarRoomAIAnalysis, warRoomAIEndpoint("prod"), form, "http://example.com"); sent.Code != 200 || provider.callCount() != 1 {
		t.Fatalf("node analysis %d", sent.Code)
	}
	result := srv.buildInvestigationAIPageData(scan, "prod", sel, "")
	if len(result.CurrentEvidence) == 0 || result.CurrentEvidence[0] != page.CurrentEvidence[0] {
		t.Fatal("local evidence changed after generation")
	}
	if len(result.GenerationEvidence) == 0 || result.GenerationEvidence[0].Details != preview.Items[0].Details ||
		result.GenerationEvidence[0].Details != provider.lastRequest().Evidence[0].Details {
		t.Fatal("cited evidence must match both approved and transmitted evidence")
	}
}

func TestLocalDiagnosticsAndExternalDisclosure(t *testing.T) {
	const exception = "org.example.broker.DestinationNotFoundException"
	const frame = "org.example.broker.Client.resolve(Client.java:210)"
	const host = "broker.example.test"
	const ip = "192.0.2.40"
	const password = "FAKE-PW-0001"
	log := stampedLog(strings.Replace(javaSenderFailure, host+":5672", host+":5672 ("+ip+")", 1))
	sink := &ai01Provider{script: []func([]int) (int, string){ai01Decision("Check the configured destination.")}}
	srv, sel := ai01Server(t, sink)
	srv.analysisTimeout = localAnalysisTimeout
	h := traceLabHarness{srv: srv}
	srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: []byte(log)}, func(bool) { h.reads++ })
	local := func() (string, string) {
		t.Helper()
		view := h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "")
		panel := h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "text/html")
		if view.Code != 200 || panel.Code != 200 {
			t.Fatalf("local analysis JSON %d HTML %d", view.Code, panel.Code)
		}
		return view.Body.String(), panelText(panel.Body.String())
	}
	srv.logTransmission = aianalysis.LogTransmissionOff
	before, panel := local()
	page := h.page(t, store.IssueCrashLoop)
	if !strings.Contains(page, traceLabName) || !strings.Contains(page, traceLabNS) || !strings.Contains(page, "OpsCart Intelligence") || h.reads != 2 {
		t.Fatal("Evidence page lost the operational target or read logs on page load")
	}
	support := section(panel, "View supporting evidence", "")
	for _, want := range []string{exception, "Client.java line 210", host} {
		if !strings.Contains(support, want) {
			t.Errorf("supporting evidence lost %q", want)
		}
	}
	for _, want := range []string{exception, "NotificationSender.dispatch", host, ip, "password=[REDACTED]"} {
		if !strings.Contains(before, want) || !strings.Contains(panel, want) {
			t.Errorf("local diagnostic lost %q", want)
		}
	}
	if !strings.Contains(before, traceLabName) || !strings.Contains(before, traceLabNS) {
		t.Fatal("local diagnosis lost the Kubernetes identity")
	}
	// The local panel summarizes the frame. The credential-protected source
	// context retains its qualified method, basename and line.
	contextText := failureContextExcerpt([]byte(log), logFailures{}).Text
	if !strings.Contains(contextText, frame) {
		t.Fatal("qualified frame lost before external disclosure")
	}
	for _, secret := range []string{password, "FAKE.TOKEN.0002", "FAKE-KEY-0003"} {
		if strings.Contains(before+panel+page+contextText, secret) {
			t.Fatal("credential appeared in derived evidence")
		}
	}
	srv.logTransmission = aianalysis.LogTransmissionExcerpts
	if scan := srv.renderInvestigationAI(t, sel); !strings.Contains(scan, "resource_name="+traceLabName) || strings.Contains(scan, "[RESOURCE_") {
		t.Fatal("locally prepared scan rows must retain the original pod name")
	}
	form := url.Values{"issue": {sel}, "container": {"trace"}, "run": {"current"}}
	rec := aiFormPost(t, srv.handleEvidencePreview, evidencePreviewEndpoint("opscart"), form, "http://example.com")
	var preview evidencePreviewResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &preview) != nil || preview.SnapshotID == "" {
		t.Fatalf("preview failed %d %s", rec.Code, rec.Body.String())
	}
	if len(sink.bodies) != 0 || h.reads != 3 {
		t.Fatal("preview called provider or read more than the selected run")
	}
	approval := url.Values{"issue": {sel}, "snapshot": {preview.SnapshotID}}
	sent := aiFormPost(t, srv.handleWarRoomAIAnalysis, warRoomAIEndpoint("opscart"), approval, "http://example.com")
	if sent.Code != http.StatusOK || len(sink.bodies) != 1 || sink.bodies[0] != preview.Disclosure.Body {
		t.Fatalf("wire and preview differ, HTTP %d", sent.Code)
	}
	for _, value := range []string{"org.example.broker", "org.example.messaging", frame, "NotificationSender.dispatch", host, ip, password, "FAKE.TOKEN.0002", "FAKE-KEY-0003", traceLabName} {
		if strings.Contains(rec.Body.String(), value) {
			t.Errorf("leaked %s into provider preview", value)
		}
	}
	for _, value := range []string{"[HOST_", "[IP_", "[ID_", "DestinationNotFoundException", "Client.java:210"} {
		if !strings.Contains(sink.bodies[0], value) {
			t.Errorf("outbound evidence missing %s", value)
		}
	}
	after, afterPanel := local()
	if before != after || panel != afterPanel || failureContextExcerpt([]byte(log), logFailures{}).Text != contextText {
		t.Error("local analysis changed after preview and transmission")
	}
	raw := decodeViewer(t, h.viewer("current", executionToken(traceLabUID, traceLatestRun)))
	if !strings.Contains(raw.Logs, frame) || !strings.Contains(raw.Logs, password) || !strings.Contains(raw.Logs, ip) {
		t.Fatal("explicit raw log viewer no longer shows original run")
	}
}

// The local sanitizer has its own identifier rules. The presence of a provider
// must not silently switch it to the external investigation alias vocabulary.
func TestLocalExcerptDoesNotUseProviderAliases(t *testing.T) {
	const id = "acme"
	data := stampedLog("org.example.PaymentGatewayException: Unable to create SessionFactory for tenant=" + id + " on broker.example.test:5672 account 123456789012")
	h := newEvidenceHarness(t, data)
	scan := h.srv.states["prod"].scan
	selection, err := findWarRoomAISelection(scan, "prod", h.srv.db, h.selector)
	if err != nil {
		t.Fatal(err)
	}
	base, err := captureWarRoomAIEvidence(scan, "prod", h.srv.db, selection)
	if err != nil {
		t.Fatal(err)
	}
	local := failureContextExcerpt([]byte(data), logFailures{}).Text
	items, err := h.srv.collectInvestigationEvidenceFor(t.Context(), "prod", scan, base, investigationFocus{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(local, "tenant="+id) || !strings.Contains(local, "broker.example.test:5672") || !strings.Contains(strings.Join(evidenceDetails(items), "\n"), "\n"+local) {
		t.Fatal("non-provider collection changed the original diagnostic context")
	}
	preview := h.preview(t)
	alias := h.srv.investigationPolicy(base).alias("ID", id)
	if strings.Contains(local, alias) || !strings.Contains(preview.Disclosure.Body, alias) ||
		strings.Contains(preview.Disclosure.Body, id) || strings.Contains(preview.Disclosure.Body, "broker.example.test") ||
		strings.Contains(preview.Disclosure.Body, "123456789012") {
		t.Fatalf("incorrect alias boundary for %q and %q", local, previewDetails(preview.Items))
	}
}
