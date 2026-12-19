package store

import (
	"fmt"
	"testing"
	"time"
)

func workloadIncident(ns, pod, issue, severity string, restarts int) IncidentData {
	return IncidentData{
		Fingerprint: WorkloadFingerprintForPod(ns, pod, issue), Namespace: ns, Resource: pod,
		IssueType: issue, Severity: severity, DetailsJSON: `{}`, RestartCount: restarts,
	}
}

func upsert(t *testing.T, s *SQLiteStore, cluster string, incidents ...IncidentData) {
	t.Helper()
	if err := s.UpsertIncidents(cluster, "scan", incidents); err != nil {
		t.Fatal(err)
	}
}

// reopen drives inc to RESOLVED in the past and back, producing one genuine
// REOPENED event outside the flap-absorption window.
func reopen(t *testing.T, s *SQLiteStore, cluster string, inc IncidentData, others ...IncidentData) {
	t.Helper()
	driveToResolved(t, s, cluster, others, "reopen-"+inc.Fingerprint)
	backdateIncidentEvents(t, s, cluster, inc.Fingerprint, flapAbsorptionWindow+time.Hour)
	upsert(t, s, cluster, append(others, inc)...)
}

func allOf(clusters ...string) RegistryQuery {
	return RegistryQuery{Clusters: clusters, Status: RegistryStatusAll}
}

func TestRegistryGroupsOneWorkloadAcrossClassifications(t *testing.T) {
	s := openTestStore(t)
	upsert(t, s, "prod",
		workloadIncident("shop", "api-7d9f8c6b5-aaaaa", IssueProbeFailure, "high", 3),
		workloadIncident("shop", "api-7d9f8c6b5-bbbbb", IssueCrashLoop, "critical", 40),
	)
	groups, total, err := s.QueryIncidentGroups(allOf("prod"))
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(groups) != 1 {
		t.Fatalf("groups = %d (total %d), want one workload group", len(groups), total)
	}
	g := groups[0]
	if g.Name != "api" || g.Kind != "Workload" || g.Namespace != "shop" || g.Count != 2 {
		t.Fatalf("group = %+v", g)
	}
	if g.Severity != "critical" || len(g.Incidents) != 2 {
		t.Fatalf("severity %q, members %d", g.Severity, len(g.Incidents))
	}
	// Each finding keeps its own focus pod and identity.
	byType := map[string]RegistryIncident{}
	for _, inc := range g.Incidents {
		byType[inc.IssueType] = inc
	}
	if byType[IssueCrashLoop].Resource != "api-7d9f8c6b5-bbbbb" ||
		byType[IssueProbeFailure].Resource != "api-7d9f8c6b5-aaaaa" {
		t.Fatalf("focus pods merged across classifications: %+v", byType)
	}
}

func TestRegistryReopenKeepsOneIdentity(t *testing.T) {
	s := openTestStore(t)
	flaky := workloadIncident("shop", "cart-5c6d7e8f9-ccccc", IssueCrashLoop, "critical", 5)
	steady := workloadIncident("shop", "web-5c6d7e8f9-ddddd", IssueCrashLoop, "critical", 1)
	upsert(t, s, "prod", flaky, steady)
	reopen(t, s, "prod", flaky, steady)

	items, total, err := s.QueryRegistryIncidents(allOf("prod"))
	if err != nil || total != 2 {
		t.Fatalf("records = %d, err %v; reopening must not duplicate", total, err)
	}
	var reopened RegistryIncident
	for _, it := range items {
		if it.Resource == flaky.Resource {
			reopened = it
		}
	}
	if reopened.ReopenCount != 1 || reopened.Status != "active" {
		t.Fatalf("reopened record = %+v", reopened)
	}

	q := allOf("prod")
	q.Recurring = true
	items, _, err = s.QueryRegistryIncidents(q)
	if err != nil || len(items) != 1 || items[0].Resource != flaky.Resource {
		t.Fatalf("recurring filter = %+v, %v", items, err)
	}
	q = allOf("prod")
	q.Status = RegistryStatusReopened
	if items, _, _ = s.QueryRegistryIncidents(q); len(items) != 1 {
		t.Fatalf("reopened filter returned %d", len(items))
	}
	c, err := s.CountRegistry(allOf("prod"))
	if err != nil || c.Recurring != 1 || c.Matching != 2 {
		t.Fatalf("counts = %+v, %v", c, err)
	}
}

func TestRegistryFlapAbsorptionIsNotRecurrence(t *testing.T) {
	s := openTestStore(t)
	inc := workloadIncident("shop", "cart-5c6d7e8f9-ccccc", IssueProbeFailure, "high", 1)
	upsert(t, s, "prod", inc)
	driveToResolved(t, s, "prod", nil, "flap")
	upsert(t, s, "prod", inc) // back within 15 minutes: absorbed

	q := allOf("prod")
	q.Recurring = true
	if items, _, err := s.QueryRegistryIncidents(q); err != nil || len(items) != 0 {
		t.Fatalf("absorbed flap counted as recurring: %+v %v", items, err)
	}
}

func TestRegistryPreservesStatefulSetOrdinals(t *testing.T) {
	s := openTestStore(t)
	upsert(t, s, "prod",
		workloadIncident("mon", "prometheus-0", IssueCrashLoop, "critical", 2),
		workloadIncident("mon", "prometheus-1", IssueCrashLoop, "critical", 2),
	)
	groups, total, err := s.QueryIncidentGroups(RegistryQuery{Clusters: []string{"prod"}, Sort: "name"})
	if err != nil || total != 2 {
		t.Fatalf("total = %d, %v; replicas must stay instance scoped", total, err)
	}
	if groups[0].Name != "prometheus-0" || groups[1].Name != "prometheus-1" {
		t.Fatalf("names = %q, %q", groups[0].Name, groups[1].Name)
	}
}

func TestRegistryKeepsSameNamesApartAcrossClustersAndNamespaces(t *testing.T) {
	s := openTestStore(t)
	pod := "api-7d9f8c6b5-aaaaa"
	upsert(t, s, "east", workloadIncident("shop", pod, IssueCrashLoop, "critical", 1),
		workloadIncident("blog", pod, IssueCrashLoop, "critical", 1))
	upsert(t, s, "west", workloadIncident("shop", pod, IssueCrashLoop, "critical", 1))

	groups, total, err := s.QueryIncidentGroups(allOf("east", "west"))
	if err != nil || total != 3 {
		t.Fatalf("total = %d, %v", total, err)
	}
	seen := map[string]bool{}
	for _, g := range groups {
		seen[g.Cluster+"|"+g.Namespace+"|"+g.Name] = true
		if g.Count != 1 {
			t.Errorf("group %s/%s/%s merged %d records", g.Cluster, g.Namespace, g.Name, g.Count)
		}
	}
	for _, want := range []string{"east|shop|api", "east|blog|api", "west|shop|api"} {
		if !seen[want] {
			t.Errorf("missing group %s", want)
		}
	}
	if groups, _, _ := s.QueryIncidentGroups(allOf("west")); len(groups) != 1 {
		t.Fatal("cluster filter leaked another cluster's history")
	}
}

func TestRegistryGroupsBeforePagination(t *testing.T) {
	s := openTestStore(t)
	var batch []IncidentData
	for i := 0; i < 30; i++ {
		pod := fmt.Sprintf("svc%02d-7d9f8c6b5-aaaaa", i)
		batch = append(batch, workloadIncident("shop", pod, IssueCrashLoop, "critical", i),
			workloadIncident("shop", pod, IssueProbeFailure, "high", i))
	}
	upsert(t, s, "prod", batch...)

	seen := map[string]bool{}
	for page := 1; page <= 2; page++ {
		q := allOf("prod")
		q.Page, q.PerPage = page, 25
		groups, total, err := s.QueryIncidentGroups(q)
		if err != nil || total != 30 {
			t.Fatalf("page %d: total %d, %v", page, total, err)
		}
		if want := map[int]int{1: 25, 2: 5}[page]; len(groups) != want {
			t.Fatalf("page %d has %d groups, want %d", page, len(groups), want)
		}
		for _, g := range groups {
			if seen[g.Key] {
				t.Fatalf("group %s repeated across pages", g.Key)
			}
			seen[g.Key] = true
			if g.Count != 2 || len(g.Incidents) != 2 {
				t.Fatalf("group %s split by pagination: count %d members %d", g.Key, g.Count, len(g.Incidents))
			}
		}
	}
}

func TestRegistrySortingIsStableAcrossPages(t *testing.T) {
	s := openTestStore(t)
	var batch []IncidentData
	for i := 0; i < 120; i++ {
		batch = append(batch, workloadIncident("shop", fmt.Sprintf("w%03d-0", i), IssueCrashLoop, "high", 0))
	}
	upsert(t, s, "prod", batch...) // identical timestamps and severities
	for _, sort := range []string{"priority", "severity", "last_seen", "first_seen", "restarts", "reopens"} {
		seen := map[string]bool{}
		for page := 1; page <= 3; page++ {
			q := allOf("prod")
			q.Sort, q.Page, q.PerPage = sort, page, 50
			items, _, err := s.QueryRegistryIncidents(q)
			if err != nil {
				t.Fatal(err)
			}
			for _, it := range items {
				if seen[it.Fingerprint] {
					t.Fatalf("sort %s repeated %s", sort, it.Fingerprint)
				}
				seen[it.Fingerprint] = true
			}
		}
		if len(seen) != 120 {
			t.Fatalf("sort %s covered %d of 120 records", sort, len(seen))
		}
	}
}

func TestRegistryFacetsAreNotLimitedTo200Records(t *testing.T) {
	s := openTestStore(t)
	var batch []IncidentData
	for i := 0; i < 250; i++ {
		batch = append(batch, workloadIncident(fmt.Sprintf("ns-%03d", i), "api-0", IssueCrashLoop, "high", 0))
	}
	batch = append(batch, workloadIncident("ns-000", "api-1", "CrashLoopBackOff", "high", 0))
	upsert(t, s, "prod", batch...)
	upsert(t, s, "other", workloadIncident("elsewhere", "x-0", IssueOOMKilled, "high", 0))

	f, err := s.RegistryFacets([]string{"prod"})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Namespaces) != 250 || f.Namespaces[249] != "ns-249" {
		t.Fatalf("namespaces = %d (last %q), want all 250", len(f.Namespaces), f.Namespaces[len(f.Namespaces)-1])
	}
	if len(f.IssueTypes) != 1 || f.IssueTypes[0] != IssueCrashLoop {
		t.Fatalf("issue types = %v, want canonical crash_loop only", f.IssueTypes)
	}
}

func TestRegistryCountsSeparateMetricsFromFilteredContext(t *testing.T) {
	s := openTestStore(t)
	gone := workloadIncident("shop", "old-0", IssueCrashLoop, "critical", 0)
	upsert(t, s, "prod", gone)
	live := []IncidentData{
		workloadIncident("shop", "api-0", IssueCrashLoop, "critical", 0),
		workloadIncident("shop", "api-0", IssueProbeFailure, "high", 0),
		workloadIncident("shop", "web-0", IssueImagePullBackOff, "high", 0),
	}
	driveToResolved(t, s, "prod", live, "counts")

	q := allOf("prod")
	q.Severity, q.Status = "high", RegistryStatusOpen
	c, err := s.CountRegistry(q)
	if err != nil {
		t.Fatal(err)
	}
	if c.Open != 3 || c.CriticalOpen != 1 || c.HighOpen != 2 || c.Resolved != 1 {
		t.Fatalf("metrics = %+v; metrics must ignore severity and status filters", c)
	}
	if c.Matching != 2 || c.Workloads != 2 || c.Resources != 0 {
		t.Fatalf("context = %+v; want 2 open high records across 2 workloads", c)
	}
}

func TestRegistryScopesNodeAndNamespaceIncidents(t *testing.T) {
	s := openTestStore(t)
	upsert(t, s, "prod",
		workloadIncident("shop", "api-0", IssueCrashLoop, "critical", 0),
		IncidentData{Fingerprint: Fingerprint("cluster", "Node", "worker-1", "Ready"), Resource: "worker-1",
			IssueType: "Ready", Severity: "critical", DetailsJSON: `{}`},
		IncidentData{Fingerprint: Fingerprint("cluster", "Node", "worker-1", "DiskPressure"), Resource: "worker-1",
			IssueType: "DiskPressure", Severity: "high", DetailsJSON: `{}`},
		workloadIncident("mon", "namespace", IssueUnprotectedNamespace, "high", 0),
		workloadIncident("mon", "namespace", IssueIdleNamespace, "medium", 0),
	)
	groups, total, err := s.QueryIncidentGroups(allOf("prod"))
	if err != nil || total != 3 {
		t.Fatalf("total = %d, %v; want workload, node and namespace groups", total, err)
	}
	byScope := map[string]IncidentGroup{}
	for _, g := range groups {
		byScope[g.Scope] = g
	}
	if n := byScope[ScopeNode]; n.Name != "worker-1" || n.Kind != "Node" || n.Count != 2 || n.Namespace != "" {
		t.Fatalf("node group = %+v", n)
	}
	if ns := byScope[ScopeNamespace]; ns.Namespace != "mon" || ns.Count != 2 {
		t.Fatalf("namespace group = %+v", ns)
	}
	q := allOf("prod")
	q.Scope = ScopeNode
	if items, total, _ := s.QueryRegistryIncidents(q); total != 2 || items[0].Scope != ScopeNode {
		t.Fatalf("node scope filter = %d %+v", total, items)
	}
	c, _ := s.CountRegistry(allOf("prod"))
	if c.Workloads != 1 || c.Resources != 2 {
		t.Fatalf("affected = %+v, want 1 workload and 2 other resources", c)
	}
}

func TestRegistryExportEmitsEveryRecordOnceInBatches(t *testing.T) {
	s := openTestStore(t)
	var batch []IncidentData
	for i := 0; i < 1203; i++ {
		batch = append(batch, workloadIncident(fmt.Sprintf("ns%d", i%7), fmt.Sprintf("w%04d-0", i), IssueCrashLoop, "high", i))
	}
	upsert(t, s, "a", batch[:600]...)
	upsert(t, s, "b", batch[600:]...)

	seen := map[string]bool{}
	calls := 0
	err := s.ExportRegistry(allOf("a", "b"), func(rows []RegistryIncident) error {
		calls++
		for _, r := range rows {
			key := r.Cluster + "|" + r.Fingerprint
			if seen[key] {
				t.Fatalf("export repeated %s", key)
			}
			seen[key] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1203 || calls < 3 {
		t.Fatalf("exported %d records in %d batches, want 1203 in >= 3", len(seen), calls)
	}
}

func TestRegistrySearchEscapesWildcards(t *testing.T) {
	s := openTestStore(t)
	upsert(t, s, "prod",
		workloadIncident("shop", "api-0", IssueCrashLoop, "high", 0),
		workloadIncident("shop", "job_runner-0", IssueCrashLoop, "high", 0),
	)
	q := allOf("prod")
	q.Text = "_runner"
	if items, _, err := s.QueryRegistryIncidents(q); err != nil || len(items) != 1 {
		t.Fatalf("search \"_runner\" = %d records, %v", len(items), err)
	}
	q.Text = "%"
	if items, _, _ := s.QueryRegistryIncidents(q); len(items) != 0 {
		t.Fatalf("search \"%%\" matched %d records as a wildcard", len(items))
	}
}

func TestRegistryReportsDatabaseErrors(t *testing.T) {
	s := openTestStore(t)
	upsert(t, s, "prod", workloadIncident("shop", "api-0", IssueCrashLoop, "high", 0))
	s.Close()
	if _, _, err := s.QueryIncidentGroups(allOf("prod")); err == nil {
		t.Error("groups on a closed database returned no error")
	}
	if _, _, err := s.QueryRegistryIncidents(allOf("prod")); err == nil {
		t.Error("incidents on a closed database returned no error")
	}
	if _, err := s.CountRegistry(allOf("prod")); err == nil {
		t.Error("counts on a closed database returned no error")
	}
	if _, err := s.RegistryFacets([]string{"prod"}); err == nil {
		t.Error("facets on a closed database returned no error")
	}
	if err := s.ExportRegistry(allOf("prod"), func([]RegistryIncident) error { return nil }); err == nil {
		t.Error("export on a closed database returned no error")
	}
}

// A workload named "namespace" and a namespace-level finding in the same
// namespace share the stored identity prefix "shop/Workload/namespace/";
// resource scope must keep them apart.
func TestRegistrySeparatesResourceScopesWithSameIdentity(t *testing.T) {
	s := openTestStore(t)
	collide := []IncidentData{
		workloadIncident("shop", "namespace-7d9f8c6b5-aaaaa", IssueCrashLoop, "critical", 1),
		workloadIncident("shop", "namespace", IssueUnprotectedNamespace, "high", 0),
	}
	upsert(t, s, "prod", collide...)
	upsert(t, s, "qa", collide...)

	for name, q := range map[string]RegistryQuery{
		"cluster":   allOf("prod"),
		"namespace": {Clusters: []string{"prod"}, Namespace: "shop", Status: RegistryStatusAll},
		"severity":  {Clusters: []string{"prod"}, Severity: "critical", Status: RegistryStatusAll},
		"clusters":  allOf("prod", "qa"),
	} {
		want := map[string]int{"cluster": 2, "namespace": 2, "severity": 1, "clusters": 4}[name]
		groups, total, err := s.QueryIncidentGroups(q)
		if err != nil || total != want || len(groups) != want {
			t.Fatalf("%s: groups %d total %d, %v; want %d", name, len(groups), total, err, want)
		}
		for _, g := range groups {
			if g.Count != 1 || len(g.Incidents) != 1 || g.Incidents[0].Scope != g.Scope {
				t.Fatalf("%s: group %s/%s merged scopes: %+v", name, g.Scope, g.Key, g)
			}
		}
	}
	c, err := s.CountRegistry(allOf("prod", "qa"))
	if err != nil || c.Workloads != 2 || c.Resources != 2 {
		t.Fatalf("counts = %+v, %v; want 2 workloads and 2 namespace resources", c, err)
	}
}

func TestRegistryNameSortUsesDisplayedName(t *testing.T) {
	s := openTestStore(t)
	upsert(t, s, "prod",
		workloadIncident("a", "zebra", IssueCrashLoop, "high", 0),
		workloadIncident("b", "apple", IssueCrashLoop, "high", 0),
		workloadIncident("kiwi", "namespace", IssueIdleNamespace, "high", 0),
		IncidentData{Fingerprint: Fingerprint("cluster", "Node", "mango", "Ready"), Resource: "mango",
			IssueType: "Ready", Severity: "high", DetailsJSON: `{}`},
	)
	names := func(desc bool) []string {
		q := allOf("prod")
		q.Sort, q.Desc, q.PerPage = "name", desc, 2
		var out []string
		for q.Page = 1; q.Page <= 2; q.Page++ {
			groups, _, err := s.QueryIncidentGroups(q)
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range groups {
				name := g.Name
				if g.Scope == ScopeNamespace {
					name = g.Namespace
				}
				out = append(out, name)
			}
		}
		return out
	}
	if got := fmt.Sprint(names(false)); got != "[apple kiwi mango zebra]" {
		t.Errorf("ascending = %s", got)
	}
	if got := fmt.Sprint(names(true)); got != "[zebra mango kiwi apple]" {
		t.Errorf("descending = %s", got)
	}
}
