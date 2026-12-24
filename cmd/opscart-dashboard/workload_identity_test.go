package main

import (
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// These tests drive DI-02D workload identity through the production paths:
// snapshot -> buildClusterScan -> War Room -> incident persistence -> AI
// request -> Investigation, on synthetic fixtures named after the
// representative lab workloads. Nothing here reads a live cluster or the
// owner's database.

const (
	idCluster    = "opscart"
	idNamespace  = "opscart-ai-lab"
	idStandalone = "trace-lab-1796224596"
	idSibling    = "trace-lab-1796224597"
	idJavaPod    = "java-identity-5b7bdb96df-c74j4"
	idJavaRS     = "java-identity-5b7bdb96df"
	idTracePod   = "trace-lab-6c9d8f7b5-x2k4q" // a real Deployment "trace-lab"
	idTraceRS    = "trace-lab-6c9d8f7b5"
)

func idControllerRef(kind, name string) metav1.OwnerReference {
	controller := true
	return metav1.OwnerReference{Kind: kind, Name: name, UID: types.UID("uid-" + name), Controller: &controller}
}

func idCrashLoopPod(name string, refs ...metav1.OwnerReference) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: idNamespace, Name: name, UID: types.UID("uid-" + name), OwnerReferences: refs},
		Spec:       corev1.PodSpec{NodeName: "node-a", Containers: []corev1.Container{{Name: "app"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
			Name: "app", RestartCount: 12,
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		}}},
	}
}

func idReplicaSet(name, deployment string) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: idNamespace, Name: name,
		UID: types.UID("uid-" + name), OwnerReferences: []metav1.OwnerReference{idControllerRef("Deployment", deployment)}}}
}

func idPods() []*corev1.Pod {
	return []*corev1.Pod{
		idCrashLoopPod(idStandalone),
		idCrashLoopPod(idSibling),
		idCrashLoopPod(idJavaPod, idControllerRef("ReplicaSet", idJavaRS)),
		idCrashLoopPod(idTracePod, idControllerRef("ReplicaSet", idTraceRS)),
	}
}

// identityScan publishes the lab snapshot and runs the production analysis pass.
func identityScan(t *testing.T) *clusterScan {
	t.Helper()
	return snapshotScan(t, clusterstate.ClusterResources{
		Pods:        idPods(),
		ReplicaSets: []*appsv1.ReplicaSet{idReplicaSet(idJavaRS, "java-identity"), idReplicaSet(idTraceRS, "trace-lab")},
		Jobs:        []*batchv1.Job{},
	})
}

// snapshotScan publishes resources (plus one node and the lab namespace)
// and runs the production analysis pass over them.
func snapshotScan(t *testing.T, resources clusterstate.ClusterResources) *clusterScan {
	t.Helper()
	resources.Nodes = []*corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}}}
	resources.Namespaces = []*corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: idNamespace}}}
	cs := clusterstate.NewClusterState(idCluster)
	cs.Update(resources)
	cs.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	return buildClusterScan(&dashboardState{costAnalyzer: analyzer.NewNodePoolCostAnalyzer("")}, cs.Publish())
}

func identityServer(t *testing.T, scan *clusterScan, client kubernetes.Interface) (*server, *store.SQLiteStore) {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv := newServer([]string{idCluster}, db, 0, false)
	srv.logsEnabled = false
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }
	srv.getState(idCluster).scan = scan
	return srv, db
}

func enrichedIssue(t *testing.T, scan *clusterScan, pod string) warRoomIssue {
	t.Helper()
	for _, issue := range collectWarRoomIssues(scan, 0) {
		if issue.Resource == pod && issue.Type == store.IssueCrashLoop {
			enrichWarRoomIdentity(&issue, scan)
			return issue
		}
	}
	t.Fatalf("no crash_loop issue for %s", pod)
	return warRoomIssue{}
}

func TestWorkloadIdentityThroughScanAndWarRoom(t *testing.T) {
	scan := identityScan(t)
	for _, tc := range []struct{ pod, want string }{
		{idStandalone, "Pod/" + idStandalone},
		{idSibling, "Pod/" + idSibling},
		{idJavaPod, "Deployment/java-identity"},
		{idTracePod, "Deployment/trace-lab"},
	} {
		issue := enrichedIssue(t, scan, tc.pod)
		if got := issue.WorkloadKind + "/" + issue.WorkloadName; got != tc.want {
			t.Errorf("%s identity = %s, want %s", tc.pod, got, tc.want)
		}
		card := renderWarRoomCard(issue, idCluster)
		if !strings.Contains(card, `title="`+tc.want+`"`) {
			t.Errorf("%s card does not carry %s: %s", tc.pod, tc.want, card)
		}
	}
	if ref, ok := scan.PodWorkloads[idNamespace+"/"+idStandalone]; ok {
		t.Fatalf("standalone pod attributed to workload %+v", ref)
	}
	if ref := scan.PodWorkloads[idNamespace+"/"+idJavaPod]; ref.Kind != "Deployment" || ref.Name != "java-identity" {
		t.Fatalf("PodWorkloads disagrees with podIdentities: %+v", ref)
	}
}

func TestWorkloadIdentityIncidentPersistenceDoesNotMerge(t *testing.T) {
	scan := identityScan(t)
	srv, db := identityServer(t, scan, fake.NewSimpleClientset())
	state := srv.getState(idCluster)
	if !persistAnalysis(state, scan, scan.report.Timestamp, func() bool { return true }) {
		t.Fatal("persistAnalysis refused a trusted pass")
	}
	for _, fp := range []string{
		store.PodFingerprint(idNamespace, idStandalone, store.IssueCrashLoop),
		store.PodFingerprint(idNamespace, idSibling, store.IssueCrashLoop),
		idNamespace + "/Workload/java-identity/crash_loop",
		idNamespace + "/Workload/trace-lab/crash_loop",
	} {
		if rec, err := db.GetIncidentHistory(idCluster, fp); err != nil || rec == nil {
			t.Errorf("missing incident %s: %v", fp, err)
		}
	}
	live := liveFindings(scan)
	if live[store.PodFingerprint(idNamespace, idStandalone, store.IssueCrashLoop)] != idStandalone {
		t.Fatalf("Incidents live evidence does not use the writer's identity: %+v", live)
	}
}

func TestWorkloadIdentityAIRequestAndCache(t *testing.T) {
	scan := identityScan(t)
	srv, db := identityServer(t, scan, fake.NewSimpleClientset())
	persistAnalysis(srv.getState(idCluster), scan, scan.report.Timestamp, func() bool { return true })

	var selection warRoomAISelection
	for _, s := range collectWarRoomAISelections(scan, idCluster, db) {
		if s.Issue.Resource == idStandalone && s.Issue.Type == store.IssueCrashLoop {
			selection = s
		}
	}
	if selection.Selector == "" {
		t.Fatal("standalone pod is not selectable for AI")
	}
	capture, err := captureWarRoomAIEvidence(scan, idCluster, db, selection)
	if err != nil {
		t.Fatal(err)
	}
	if capture.Request.ResourceKind != "Pod" || capture.Request.ResourceName != idStandalone {
		t.Fatalf("AI identity = %s/%s, want Pod/%s", capture.Request.ResourceKind, capture.Request.ResourceName, idStandalone)
	}
	if details := capture.Request.Evidence[0].Details; !strings.Contains(details, "resource_kind=Pod; resource_name="+idStandalone) ||
		strings.Contains(details, "Deployment") {
		t.Fatalf("identity evidence = %q", details)
	}
	if !strings.Contains(selection.Identity, "Pod/"+idStandalone) {
		t.Fatalf("selection identity = %q", selection.Identity)
	}

	// A selector or cache entry made under the legacy key cannot address
	// the corrected identity, and the fallback recovers only the key a
	// selector was actually built from.
	legacyFP := store.WorkloadFingerprintForPod(idNamespace, idStandalone, store.IssueCrashLoop)
	legacySelector := warRoomAISelector(idCluster, legacyFP, idStandalone, "")
	if legacySelector == selection.Selector {
		t.Fatal("legacy and corrected identities share an AI selector")
	}
	if fp, ok := selectorFingerprint(idCluster, selection.Selector, selection.Issue); !ok || fp != selection.Fingerprint {
		t.Fatalf("selectorFingerprint(current) = %q, %v", fp, ok)
	}
	if fp, ok := selectorFingerprint(idCluster, legacySelector, selection.Issue); !ok || fp != legacyFP {
		t.Fatalf("selectorFingerprint(legacy) = %q, %v", fp, ok)
	}
	if _, ok := selectorFingerprint(idCluster, "forged", selection.Issue); ok {
		t.Fatal("unknown selector resolved to a fingerprint")
	}
	cache := newWarRoomAICache(4, warRoomAICacheTTL, time.Now)
	cache.put(warRoomAICacheEntry{ClusterKey: idCluster, Selector: legacySelector, EvidenceHash: capture.Hash})
	if _, found, _ := cache.get(idCluster, selection.Selector, capture.Hash, ""); found {
		t.Fatal("a cached legacy-identity analysis was served for the corrected identity")
	}
}

func TestWorkloadIdentityInvestigationPage(t *testing.T) {
	scan := identityScan(t)
	client := fake.NewSimpleClientset(idPods()[0], idPods()[2])
	srv, db := identityServer(t, scan, client)
	// A legacy record grouped the standalone pods under a name prefix.
	if err := db.UpsertIncidents(idCluster, "legacy", []store.IncidentData{{
		Fingerprint: store.WorkloadFingerprintForPod(idNamespace, idSibling, store.IssueCrashLoop),
		Namespace:   idNamespace, Resource: idSibling, IssueType: store.IssueCrashLoop, Severity: "critical",
	}}); err != nil {
		t.Fatal(err)
	}
	persistAnalysis(srv.getState(idCluster), scan, scan.report.Timestamp, func() bool { return true })
	query := url.Values{"cluster": {idCluster}, "ns": {idNamespace}, "type": {store.IssueCrashLoop}}

	query.Set("pod", idStandalone)
	body := investigate(t, srv, "/investigate?"+query.Encode())
	if !strings.Contains(body, scopeRow("Tracking", "Pod scoped")) || strings.Contains(body, "Deployment/trace-lab") || strings.Contains(body, "Deployment scoped") {
		t.Fatal("standalone Investigation identity is not Pod scoped")
	}
	if !strings.Contains(body, "Unverified history") || !strings.Contains(body, "Workload/trace-lab") {
		t.Fatal("legacy grouped record is not disclosed as unverified history")
	}

	query.Set("pod", idJavaPod)
	body = investigate(t, srv, "/investigate?"+query.Encode())
	if !strings.Contains(body, scopeRow("Tracking", "Deployment scoped")) || strings.Contains(body, "Unverified history") {
		t.Fatal("Deployment Investigation identity wrong")
	}
	if got := replicaSetGETCount(client); got != 0 {
		t.Fatalf("ReplicaSet GETs = %d; snapshot evidence must avoid the live read", got)
	}
}

func scopeRow(key, value string) string {
	return `inv-scope-key">` + key + `</span><span class="inv-scope-value">` + value
}

func TestWorkloadIdentityDeepLinkAfterPodDeletion(t *testing.T) {
	scan := identityScan(t)
	srv, db := identityServer(t, scan, fake.NewSimpleClientset())
	persistAnalysis(srv.getState(idCluster), scan, scan.report.Timestamp, func() bool { return true })

	podKey := store.PodFingerprint(idNamespace, idStandalone, store.IssueCrashLoop)
	if got := srv.historyFingerprint(idCluster, idNamespace, idStandalone, store.IssueCrashLoop, ownership.Identity{}, false); got != podKey {
		t.Fatalf("deleted standalone pod reads %q, want its Pod-scope record", got)
	}
	if got := srv.historyFingerprint(idCluster, idNamespace, "never-standalone-abcde", store.IssueCrashLoop, ownership.Identity{}, false); got == podKey || store.IsPodFingerprint(got) {
		t.Fatalf("pod with no Pod-scope record reads %q", got)
	}
	if got := srv.historyFingerprint(idCluster, idNamespace, idJavaPod, store.IssueCrashLoop, scan.podIdentities[idNamespace+"/"+idJavaPod], true); got != idNamespace+"/Workload/java-identity/crash_loop" {
		t.Fatalf("Deployment pod reads %q", got)
	}

	// The Incidents registry links the Pod-scope record to exactly its pod.
	incidents, _, err := db.QueryRegistryIncidents(store.RegistryQuery{Clusters: []string{idCluster}})
	if err != nil {
		t.Fatal(err)
	}
	for _, inc := range incidents {
		if inc.Fingerprint != podKey {
			continue
		}
		href := incidentInvestigateHref(inc)
		if !strings.Contains(href, "pod="+idStandalone) || !strings.Contains(href, "cluster="+idCluster) {
			t.Fatalf("Pod-scope deep link = %q", href)
		}
		// Kubernetes reports the pod gone: the page still reads its record.
		body := investigate(t, srv, href)
		if !strings.Contains(body, "Pod no longer exists") || !strings.Contains(body, "<h1>"+idStandalone+"</h1>") ||
			!strings.Contains(body, `title="Workload kind">Pod<`) {
			t.Fatal("deleted standalone pod not reported under its Pod identity")
		}
		return
	}
	t.Fatalf("Pod-scope record %q not in the registry", podKey)
}

// Pods named like Deployment "api"'s pods whose ownership is unknown or
// only partly verified. None may join the verified Deployment's incident
// through its name, share another pod's AI result or evidence, or be shown
// as the Deployment.
const (
	gapRS          = "api-7d8f9c6b5" // verified: controlled by Deployment "api"
	gapVerified    = "api-7d8f9c6b5-aaaaa"
	gapMalformed   = "api-7d8f9c6b5-bbbbb" // controller reference without a UID
	gapConflicting = "api-7d8f9c6b5-ccccc" // two controller references
	gapUnobserved  = "api-5c4b3a2d1-ddddd" // its ReplicaSet is not in the snapshot
	gapReplaced    = "api-7d8f9c6b5-eeeee" // names gapRS, but another UID
)

func gapPods() []*corev1.Pod {
	malformed := idControllerRef("ReplicaSet", gapRS)
	malformed.UID = ""
	replaced := idControllerRef("ReplicaSet", gapRS)
	replaced.UID = "uid-deleted-replicaset"
	return []*corev1.Pod{
		idCrashLoopPod(gapVerified, idControllerRef("ReplicaSet", gapRS)),
		idCrashLoopPod(gapMalformed, malformed),
		idCrashLoopPod(gapConflicting, idControllerRef("ReplicaSet", gapRS), idControllerRef("StatefulSet", "api")),
		idCrashLoopPod(gapUnobserved, idControllerRef("ReplicaSet", "api-5c4b3a2d1")),
		idCrashLoopPod(gapReplaced, replaced),
	}
}

func TestIncompleteOwnershipNeverJoinsAVerifiedWorkload(t *testing.T) {
	pods := gapPods()
	scan := snapshotScan(t, clusterstate.ClusterResources{Pods: pods,
		ReplicaSets: []*appsv1.ReplicaSet{idReplicaSet(gapRS, "api")}, Jobs: []*batchv1.Job{}})
	h := newIdentityHarness(t)
	h.publish(t, scan)
	deploymentKey := store.WorkloadFingerprintForPod(idNamespace, gapVerified, store.IssueCrashLoop)

	for _, tc := range []struct {
		pod, identity, disclosure, fingerprint string
	}{
		{gapVerified, "Deployment/api", "", deploymentKey},
		{gapMalformed, "Pod/" + gapMalformed, "ownership=unknown (malformed_reference)", store.PodFingerprint(idNamespace, gapMalformed, store.IssueCrashLoop)},
		{gapConflicting, "Pod/" + gapConflicting, "ownership=unknown (conflicting_controllers)", store.PodFingerprint(idNamespace, gapConflicting, store.IssueCrashLoop)},
		// A partial chain keeps the legacy key: during a rollout an
		// unobserved new ReplicaSet looks exactly like this (see the
		// rollout test below). It is never presented as the Deployment.
		{gapUnobserved, "ReplicaSet/api-5c4b3a2d1", "ownership=partial (parent_unobserved)", deploymentKey},
		{gapReplaced, "ReplicaSet/" + gapRS, "ownership=partial (parent_uid_mismatch)", deploymentKey},
	} {
		t.Run(tc.pod, func(t *testing.T) {
			issue := enrichedIssue(t, scan, tc.pod)
			if got := issue.WorkloadKind + "/" + issue.WorkloadName; got != tc.identity {
				t.Fatalf("identity = %s, want %s", got, tc.identity)
			}
			if fp := scan.incidentFingerprint(issue); fp != tc.fingerprint {
				t.Fatalf("fingerprint = %s, want %s", fp, tc.fingerprint)
			}
			if rec, err := h.db.GetIncidentHistory(idCluster, tc.fingerprint); err != nil || rec == nil {
				t.Fatalf("incident %s not recorded: %v", tc.fingerprint, err)
			}
			sel := h.selection(t, scan, tc.pod)
			capture, err := captureWarRoomAIEvidence(scan, idCluster, h.db, sel)
			if err != nil {
				t.Fatal(err)
			}
			details := capture.Request.Evidence[0].Details
			if (tc.disclosure == "") == strings.Contains(details, "ownership=") || !strings.Contains(details, tc.disclosure) ||
				capture.Request.ResourceKind == "Deployment" && tc.pod != gapVerified {
				t.Fatalf("AI identity = %s/%s, %q", capture.Request.ResourceKind, capture.Request.ResourceName, details)
			}
			if previewPodUID(scan, capture) != "uid-"+tc.pod {
				t.Fatal("AI evidence is not this pod's")
			}
			// The CLI decides Pod scope from the pod alone (no ReplicaSet
			// evidence) and derives the same key against the same database.
			pod := pods[slices.IndexFunc(pods, func(p *corev1.Pod) bool { return p.Name == tc.pod })]
			if cli := store.IncidentFingerprint(idNamespace, tc.pod, store.IssueCrashLoop, ownership.Resolve(pod, nil)); cli != tc.fingerprint {
				t.Fatalf("CLI fingerprint = %s, dashboard %s", cli, tc.fingerprint)
			}
		})
	}

	t.Run("untrustworthy pods share no AI result or history", func(t *testing.T) {
		malformed, conflicting := h.selection(t, scan, gapMalformed), h.selection(t, scan, gapConflicting)
		if malformed.Selector == conflicting.Selector {
			t.Fatal("pods share an AI selector")
		}
		h.analyze(t, malformed.Selector, false)
		if body := h.analyze(t, conflicting.Selector, false); strings.Contains(body, `"status":"cached"`) || h.provider.callCount() != 2 {
			t.Fatalf("one pod's analysis served for the other: %s", body)
		}
		for _, pod := range []string{gapMalformed, gapConflicting} {
			id, observed := scan.podIdentity(idNamespace, pod)
			fp := h.srv.historyFingerprint(idCluster, idNamespace, pod, store.IssueCrashLoop, id, observed)
			// The Deployment's record is only named as a name-grouped
			// record, never read as this pod's history.
			if fp == deploymentKey || h.srv.legacyIdentity(idCluster, idNamespace, pod, store.IssueCrashLoop, fp) != "Workload/api" {
				t.Fatalf("%s reads %s", pod, fp)
			}
		}
	})

	t.Run("Investigation states the incomplete identity", func(t *testing.T) {
		client := fake.NewSimpleClientset(pods[1], pods[3])
		h.srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }
		query := url.Values{"cluster": {idCluster}, "ns": {idNamespace}, "type": {store.IssueCrashLoop}}
		query.Set("pod", gapMalformed)
		if body := investigate(t, h.srv, "/investigate?"+query.Encode()); !strings.Contains(body, scopeRow("Tracking", "Pod scoped · ownership unverified")) {
			t.Fatal("unknown ownership not disclosed")
		}
		query.Set("pod", gapUnobserved)
		if body := investigate(t, h.srv, "/investigate?"+query.Encode()); !strings.Contains(body,
			scopeRow("Tracking", "ReplicaSet scoped · higher controller not established")) || strings.Contains(body, "Deployment scoped") {
			t.Fatal("partial ownership not disclosed")
		}
	})
}

// A rollout whose new ReplicaSet is not yet observed, then whose ReplicaSet
// evidence is unavailable altogether, then recovers, keeps one incident
// episode: the evidence gap creates no artificial resolve or reopen.
func TestDeploymentRolloutSurvivesOwnershipEvidenceGap(t *testing.T) {
	const newRS, newPod = "api-5c4b3a2d1", "api-5c4b3a2d1-fffff"
	oldPod := idCrashLoopPod(gapVerified, idControllerRef("ReplicaSet", gapRS))
	rolledPod := idCrashLoopPod(newPod, idControllerRef("ReplicaSet", newRS))
	deploymentKey := store.WorkloadFingerprintForPod(idNamespace, gapVerified, store.IssueCrashLoop)
	h := newIdentityHarness(t)
	var firstSeen time.Time
	for i, pass := range []struct {
		name        string
		pods        []*corev1.Pod
		replicaSets []*appsv1.ReplicaSet
		identity    string // of the newest pod
	}{
		{"before the rollout", []*corev1.Pod{oldPod}, []*appsv1.ReplicaSet{idReplicaSet(gapRS, "api")}, "Deployment/api"},
		{"new ReplicaSet not yet observed", []*corev1.Pod{oldPod, rolledPod}, []*appsv1.ReplicaSet{idReplicaSet(gapRS, "api")}, "ReplicaSet/" + newRS},
		{"ReplicaSet evidence unavailable", []*corev1.Pod{rolledPod}, nil, "ReplicaSet/" + newRS},
		{"evidence recovered", []*corev1.Pod{rolledPod}, []*appsv1.ReplicaSet{idReplicaSet(gapRS, "api"), idReplicaSet(newRS, "api")}, "Deployment/api"},
	} {
		scan := snapshotScan(t, clusterstate.ClusterResources{Pods: pass.pods, ReplicaSets: pass.replicaSets, Jobs: []*batchv1.Job{}})
		h.publish(t, scan)
		newest := pass.pods[len(pass.pods)-1].Name
		issue := enrichedIssue(t, scan, newest)
		if got := issue.WorkloadKind + "/" + issue.WorkloadName; got != pass.identity || scan.incidentFingerprint(issue) != deploymentKey {
			t.Fatalf("%s: %s is %s under %s", pass.name, newest, got, scan.incidentFingerprint(issue))
		}
		rec, err := h.db.GetIncidentHistory(idCluster, deploymentKey)
		if err != nil || rec == nil || rec.Status != "active" {
			t.Fatalf("%s: incident = %+v, %v", pass.name, rec, err)
		}
		if i == 0 {
			firstSeen = rec.FirstSeen
		} else if !rec.FirstSeen.Equal(firstSeen) {
			t.Fatalf("%s: a new episode began", pass.name)
		}
	}
	events, err := h.db.GetIncidentTimeline(idCluster, deploymentKey)
	if err != nil || countIncidentEvents(events, "DETECTED") != 1 || countIncidentEvents(events, "RESOLVED") != 0 ||
		countIncidentEvents(events, "REOPENED") != 0 {
		t.Fatalf("journal = %+v, %v; want one uninterrupted episode", events, err)
	}
}
