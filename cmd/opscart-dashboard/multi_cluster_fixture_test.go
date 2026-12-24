package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	fixtureWorkloads  = 362
	fixtureNamespaces = 352 // 714 findings in all
	longClusterName   = "aks-production-westeurope-shared-platform-services-very-long-region-cluster-name-02"
	longNamespaceName = "payments-reconciliation-and-settlement-batch-processing-europe-n"
)

// multiClusterFixture serves 714 synthetic findings from the given number of
// clusters, 362 of them workload findings. The first cluster holds 40% of
// them and by far the highest restart counts, and every cluster uses the same
// workload names. From 11 clusters up, one cluster reports nothing, one is
// stale (its findings must never be counted) and one is unavailable. No real
// cluster can be reached.
func multiClusterFixture(t *testing.T, clusters int) *server {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "review")
	t.Setenv("OPSCART_AUTH_PASS", "synthetic")
	names := make([]string, clusters)
	for i := range names {
		names[i] = fmt.Sprintf("cluster-%02d", i+1)
	}
	reporting := clusters
	if clusters > 1 {
		names[1] = longClusterName
	}
	if clusters >= 11 {
		reporting = clusters - 3
		names[clusters-3], names[clusters-2], names[clusters-1] = "empty-dev", "stale-staging", "unavailable-dr"
	}
	srv, fx := newIncidentFixture(t, names...)
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) {
		return fake.NewSimpleClientset(), nil
	}

	now := time.Now()
	scans := make([]*clusterScan, reporting)
	for i := range scans {
		scans[i] = scanWith(now, nil)
		scans[i].netAudit = &analyzer.NetworkPolicyAudit{}
	}
	owner := func(i int) int {
		if reporting == 1 || i%5 < 2 {
			return 0
		}
		return 1 + (i-i/5*2-2)%(reporting-1)
	}
	for i := 0; i < fixtureWorkloads; i++ {
		c := owner(i)
		audit := scans[c].wasteAudit
		pod := analyzer.StalePod{Name: fmt.Sprintf("checkout-%03d", len(audit.StalePods)), Namespace: "payments",
			Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical", RestartCount: int32(i % 90)}
		if len(audit.StalePods)%3 != 0 {
			pod.Severity = "high"
		}
		if len(audit.StalePods) == 1 {
			pod.Namespace = longNamespaceName
		}
		if c == 0 {
			pod.RestartCount += 5000
		}
		audit.StalePods = append(audit.StalePods, pod)
	}
	for i := 0; i < fixtureNamespaces; i++ {
		audit := scans[owner(i)].netAudit
		audit.UnprotectedNamespaces = append(audit.UnprotectedNamespaces, analyzer.NamespaceNetworkStatus{
			Name: fmt.Sprintf("team-%03d", len(audit.UnprotectedNamespaces)), PodCount: 4})
	}
	for i, scan := range scans {
		publishFixture(t, srv, fx.db, names[i], scan, now)
	}
	if clusters >= 11 {
		publishFixture(t, srv, fx.db, "empty-dev", scanWith(now, nil), now)
		publishFixture(t, srv, fx.db, "stale-staging", scanWith(now, []analyzer.StalePod{{Name: "stale-only-0",
			Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical",
			RestartCount: 99999}}), now.Add(-2*staleAfter))
		srv.states["unavailable-dr"] = &dashboardState{ctx: "unavailable-dr", db: fx.db, initFailure: acquisition.FailureUnreachable}
	}
	return srv
}

// publishFixture makes scan the cluster's current state and records its
// workload findings as incidents.
func publishFixture(t *testing.T, srv *server, db store.Store, cluster string, scan *clusterScan, completed time.Time) {
	t.Helper()
	setReporting(srv, cluster, scan, completed)
	if srv.kubectlContexts == nil {
		srv.kubectlContexts = map[string]string{}
	}
	srv.kubectlContexts[cluster] = cluster
	var incidents []store.IncidentData
	for _, pod := range scan.wasteAudit.StalePods {
		incidents = append(incidents, podIncident(pod.Namespace, pod.Name, store.IssueCrashLoop, pod.Severity))
	}
	upsertIncidents(t, db, cluster, incidents...)
}
