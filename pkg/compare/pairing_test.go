package compare

import (
	"errors"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
)

func rowNames(r *Result) map[string]Pairing {
	out := map[string]Pairing{}
	for _, w := range r.Workloads {
		out[string(w.Kind)+"/"+w.Name] = w.Pairing
	}
	return out
}

func wantRows(t *testing.T, r *Result, want map[string]Pairing) {
	t.Helper()
	got := rowNames(r)
	if len(got) != len(want) || len(r.Workloads) != len(want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	for name, p := range want {
		if got[name] != p {
			t.Errorf("%s = %q, want %q", name, got[name], p)
		}
	}
}

func TestWorkloadsPairByKindAndName(t *testing.T) {
	dev := []any{deployment("dev", "api"), deployment("dev", "orders"), statefulSet("dev", "orders"), daemonSet("dev", "agent")}
	other := []any{deployment("other", "ignored"), statefulSet("other", "ignored")}
	qe := func(ns string) []any {
		return []any{deployment(ns, "api"), deployment(ns, "Orders"), statefulSet(ns, "orders"), daemonSet(ns, "agent2")}
	}
	want := map[string]Pairing{
		"Deployment/api": PairingPaired, "Deployment/orders": PairingReferenceOnly, "Deployment/Orders": PairingTargetOnly,
		"StatefulSet/orders": PairingPaired, "DaemonSet/agent": PairingReferenceOnly, "DaemonSet/agent2": PairingTargetOnly,
	}
	one := snapshot("c1", append(append(dev, qe("qe")...), other...))
	sameName, otherName := snapshot("c2", append(qe("dev"), other...)), snapshot("c2", append(qe("prod"), other...))
	for _, tt := range []struct {
		name string
		req  Request
	}{
		{"same cluster, two namespaces", Request{Reference: side("c1", "dev", one), Target: side("c1", "qe", one)}},
		{"two clusters, same namespace", Request{Reference: side("c1", "dev", one), Target: side("c2", "dev", sameName)}},
		{"two clusters, two namespaces", Request{Reference: side("c1", "dev", one), Target: side("c2", "prod", otherName)}},
	} {
		t.Run(tt.name, func(t *testing.T) { wantRows(t, mustCompare(t, tt.req), want) })
	}
	t.Run("selected kinds", func(t *testing.T) {
		r := mustCompare(t, Request{Reference: side("c1", "dev", one), Target: side("c1", "qe", one), Kinds: []Kind{DaemonSet, DaemonSet}})
		wantRows(t, r, map[string]Pairing{"DaemonSet/agent": PairingReferenceOnly, "DaemonSet/agent2": PairingTargetOnly})
		if len(r.Evidence) != 2 || len(r.Excluded) != 1 {
			t.Errorf("evidence %v and exclusions %v for one kind", r.Evidence, r.Excluded)
		}
	})
}

func TestInvalidRequests(t *testing.T) {
	c1, again, c2 := snapshot("c1", nil), snapshot("c1", nil), snapshot("c2", nil)
	for _, tt := range []struct {
		name string
		req  Request
		want error
	}{
		{"no namespace", Request{Reference: side("c1", "dev", c1), Target: side("c1", "", c1)}, ErrNamespace},
		{"snapshot of another cluster", Request{Reference: side("c1", "dev", c1), Target: side("c3", "dev", c2)}, ErrCluster},
		{"two snapshots of one cluster", Request{Reference: side("c1", "dev", c1), Target: side("c1", "qe", again)}, ErrSnapshot},
		{"one snapshot missing for one cluster", Request{Reference: side("c1", "dev", c1), Target: side("c1", "qe", nil)}, ErrSnapshot},
		{"unknown kind", Request{Reference: side("c1", "dev", c1), Target: side("c2", "dev", c2), Kinds: []Kind{"CronJob"}}, ErrKind},
		{"unknown policy", Request{Reference: side("c1", "dev", c1), Target: side("c2", "dev", c2), Policy: "v0"}, ErrPolicy},
	} {
		if r, err := Compare(tt.req); !errors.Is(err, tt.want) || r != nil {
			t.Errorf("%s: result %v, error %v, want %v", tt.name, r, err, tt.want)
		}
	}
}

// Only a current inventory shows that a workload is missing. Everything else
// must stay an open question.
func TestAbsenceNeedsACurrentInventory(t *testing.T) {
	const kind = clusterstate.ResourceDeployments
	for _, tt := range []struct {
		availability clusterstate.Availability
		failure      clusterstate.Failure
		completeness Completeness
		missing      Pairing // api exists only in the reference
		paired       Pairing // web exists on both sides
		config       Configuration
	}{
		{clusterstate.AvailabilityCurrent, "", CompletenessComplete, PairingReferenceOnly, PairingPaired, ConfigurationMatch},
		{clusterstate.AvailabilityRecovering, "", CompletenessPartial, PairingNotComparable, PairingPaired, ConfigurationIncomplete},
		{clusterstate.AvailabilityStale, clusterstate.FailureUnreachable, CompletenessPartial, PairingNotComparable, PairingPaired, ConfigurationIncomplete},
		// The lists of a kind that never finished loading can hold objects.
		{clusterstate.AvailabilityPending, "", CompletenessNone, PairingNotComparable, PairingNotComparable, ConfigurationNotComparable},
		{clusterstate.AvailabilityUnavailable, clusterstate.FailurePermission, CompletenessNone, PairingNotComparable, PairingNotComparable, ConfigurationNotComparable},
		{clusterstate.AvailabilityNotCollected, "", CompletenessNone, PairingNotComparable, PairingNotComparable, ConfigurationNotComparable},
	} {
		t.Run(string(tt.availability), func(t *testing.T) {
			ref := snapshot("c1", []any{deployment("shop", "api"), deployment("shop", "web"), daemonSet("shop", "agent")})
			tgt := snapshot("c2", []any{deployment("shop", "web")}, availability(kind, tt.availability, tt.failure))
			r := mustCompare(t, Request{Reference: side("c1", "shop", ref), Target: side("c2", "shop", tgt)})
			wantRows(t, r, map[string]Pairing{"Deployment/api": tt.missing, "Deployment/web": tt.paired,
				"DaemonSet/agent": PairingReferenceOnly}) // another kind's state changes nothing here
			e := r.Evidence[0]
			if e.Resource != kind || e.Completeness != tt.completeness || e.Target.Availability != tt.availability || e.Target.Failure != tt.failure {
				t.Errorf("evidence = %+v", e)
			}
			web := r.Workloads[1]
			if web.Configuration != tt.config {
				t.Errorf("web = %s, want %s", web.Configuration, tt.config)
			}
			if tt.availability != clusterstate.AvailabilityCurrent {
				if len(web.Reasons) != 1 || web.Reasons[0] != ReasonTargetNotCurrent || web.Coverage.Complete || web.Health.Status != HealthUnknown {
					t.Errorf("web does not say what is missing: %+v", web)
				}
			}

			mirrored := mustCompare(t, Request{Reference: side("c2", "shop", tgt), Target: side("c1", "shop", ref)})
			want := tt.missing
			if want == PairingReferenceOnly {
				want = PairingTargetOnly
			}
			if got := rowNames(mirrored)["Deployment/api"]; got != want {
				t.Errorf("mirrored api = %s, want %s", got, want)
			}
		})
	}
}

func TestMissingSnapshotIsUnknown(t *testing.T) {
	ref := snapshot("c1", []any{deployment("shop", "api")})
	r := mustCompare(t, Request{Reference: side("c1", "shop", ref), Target: side("c2", "shop", nil)})
	wantRows(t, r, map[string]Pairing{"Deployment/api": PairingNotComparable})
	for _, e := range r.Evidence {
		if e.Target.Availability != AvailabilityNoSnapshot || e.Completeness != CompletenessNone {
			t.Errorf("evidence = %+v", e)
		}
	}
	none := mustCompare(t, Request{Reference: side("c1", "dev", nil), Target: side("c1", "qe", nil)})
	if len(none.Workloads) != 0 || none.Evidence[0].Completeness != CompletenessNone {
		t.Errorf("two missing snapshots = %+v", none)
	}
}

func TestEmptyInventoriesAreValid(t *testing.T) {
	empty, full := snapshot("c1", []any{namespace("shop"), namespace("a"), namespace("b")}), snapshot("c2", []any{statefulSet("shop", "db")})
	r := mustCompare(t, Request{Reference: side("c1", "shop", empty), Target: side("c2", "shop", full)})
	wantRows(t, r, map[string]Pairing{"StatefulSet/db": PairingTargetOnly})
	r = mustCompare(t, Request{Reference: side("c1", "a", empty), Target: side("c1", "b", empty)})
	if len(r.Workloads) != 0 || r.Evidence[0].Completeness != CompletenessComplete {
		t.Errorf("two empty namespaces = %+v", r)
	}
}

// The aggregate acquisition state answers for kinds the comparison does not
// read, so it must not decide anything.
func TestAggregateStateIsNotUsed(t *testing.T) {
	snap := snapshot("c1", []any{deployment("dev", "api"), namespace("qe")}, func(s *clusterstate.ClusterState) {
		s.SetAcquisitionState(clusterstate.AcquisitionDegraded)
	})
	r := mustCompare(t, Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)})
	wantRows(t, r, map[string]Pairing{"Deployment/api": PairingReferenceOnly})
}

func TestStaleDifferenceIsPartial(t *testing.T) {
	ref := snapshot("c1", []any{deployment("shop", "api")})
	tgt := snapshot("c2", []any{deployment("shop", "api", func(d *appsv1.Deployment) { d.Spec.MinReadySeconds = 9 })},
		availability(clusterstate.ResourceDeployments, clusterstate.AvailabilityStale, clusterstate.FailureUnreachable))
	r := mustCompare(t, Request{Reference: side("c1", "shop", ref), Target: side("c2", "shop", tgt)})
	if w := r.Workloads[0]; w.Configuration != ConfigurationDifferent || w.Coverage.Complete || len(w.Differences) != 1 {
		t.Errorf("row = %+v", w)
	}
	if r.Summary.Different != 1 || r.Summary.DifferentPartial != 1 {
		t.Errorf("summary = %+v", r.Summary)
	}
}

func TestDuplicateIdentityIsAmbiguous(t *testing.T) {
	first, second := deployment("dev", "api"), deployment("dev", "api", func(d *appsv1.Deployment) { d.Spec.Paused = true })
	snap := snapshot("c1", []any{first, second, deployment("qe", "api")})
	r := mustCompare(t, Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)})
	w := r.Workloads[0]
	if len(r.Workloads) != 1 || w.Pairing != PairingAmbiguous || w.Configuration != ConfigurationNotComparable ||
		w.Health.Status != HealthUnknown || w.Reasons[0] != ReasonDuplicateIdentity {
		t.Errorf("rows = %+v", r.Workloads)
	}
}
