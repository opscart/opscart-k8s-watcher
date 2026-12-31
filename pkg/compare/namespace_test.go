package compare

import (
	"slices"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
)

// The reference holds a Deployment and a DaemonSet that the target lacks.
// Only a namespace known to exist makes them missing.
func TestAbsenceNeedsAnExistingNamespace(t *testing.T) {
	const kind = clusterstate.ResourceNamespaces
	shop := namespace("shop")
	for _, tt := range []struct {
		name         string
		objects      []any
		availability clusterstate.Availability
		failure      clusterstate.Failure
		state        NamespaceState
		workloads    int
		pairing      Pairing
		reason       Reason
	}{
		{"with workloads", []any{shop, deployment("shop", "web")}, clusterstate.AvailabilityCurrent, "", NamespaceExists, 1, PairingReferenceOnly, ""},
		{"empty", []any{shop}, clusterstate.AvailabilityCurrent, "", NamespaceExists, 0, PairingReferenceOnly, ""},
		{"nonexistent", []any{namespace("shop2"), deployment("shop2", "api")}, clusterstate.AvailabilityCurrent, "",
			NamespaceNotFound, 0, PairingNotComparable, ReasonTargetNamespaceNotFound},
		// Last known namespaces can have been deleted since.
		{"recovering", []any{shop}, clusterstate.AvailabilityRecovering, "", NamespaceUnverified, 0, PairingNotComparable, ReasonTargetNamespaceUnverified},
		{"stale", []any{shop}, clusterstate.AvailabilityStale, clusterstate.FailureUnreachable, NamespaceUnverified, 0, PairingNotComparable, ReasonTargetNamespaceUnverified},
		{"pending", []any{shop}, clusterstate.AvailabilityPending, "", NamespaceUnverified, 0, PairingNotComparable, ReasonTargetNamespaceUnverified},
		{"unavailable", nil, clusterstate.AvailabilityUnavailable, clusterstate.FailureUnreachable, NamespaceUnverified, 0, PairingNotComparable, ReasonTargetNamespaceUnverified},
		{"denied", nil, clusterstate.AvailabilityUnavailable, clusterstate.FailurePermission, NamespaceUnverified, 0, PairingNotComparable, ReasonTargetNamespaceUnverified},
		{"not collected", nil, clusterstate.AvailabilityNotCollected, "", NamespaceUnverified, 0, PairingNotComparable, ReasonTargetNamespaceUnverified},
		// A workload can only be in a namespace that exists.
		{"denied with workloads", []any{deployment("shop", "web")}, clusterstate.AvailabilityUnavailable, clusterstate.FailurePermission,
			NamespaceExists, 1, PairingReferenceOnly, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ref := snapshot("c1", []any{deployment("shop", "api"), daemonSet("shop", "agent"), deployment("shop", "web")})
			tgt := snapshot("c2", tt.objects, availability(kind, tt.availability, tt.failure))
			r := mustCompare(t, Request{Reference: side("c1", "shop", ref), Target: side("c2", "shop", tgt)})
			if s := r.Target; s.NamespaceState != tt.state || s.WorkloadCount == nil || *s.WorkloadCount != tt.workloads {
				t.Errorf("target = %+v, want %s with %d workloads", s, tt.state, tt.workloads)
			}
			if r.Reference.NamespaceState != NamespaceExists || *r.Reference.WorkloadCount != 3 {
				t.Errorf("reference = %+v", r.Reference)
			}
			e := r.Evidence[len(r.Evidence)-1]
			if e.Resource != kind || e.Target.Availability != tt.availability || e.Target.Failure != tt.failure {
				t.Errorf("evidence = %+v", e)
			}
			var reasons []Reason
			if tt.reason != "" {
				reasons = []Reason{tt.reason}
			}
			web := PairingPaired
			if tt.workloads == 0 {
				web = tt.pairing
			}
			wantRows(t, r, map[string]Pairing{"Deployment/api": tt.pairing, "DaemonSet/agent": tt.pairing, "Deployment/web": web})
			for _, w := range r.Workloads {
				if w.Pairing == PairingPaired {
					if w.Configuration != ConfigurationMatch || len(w.Reasons) != 0 {
						t.Errorf("a pair on current inventories = %+v", w)
					}
				} else if !slices.Equal(w.Reasons, reasons) || w.Coverage.Applicable != 0 || w.Coverage.Complete || w.Health.Status != HealthUnknown {
					t.Errorf("%s = %+v, want reasons %v and no coverage", w.Name, w, reasons)
				}
			}
			if tt.reason != "" && r.Summary.ReferenceOnly+r.Summary.TargetOnly != 0 {
				t.Errorf("summary claims missing workloads: %+v", r.Summary)
			}

			mirrored := mustCompare(t, Request{Reference: side("c2", "shop", tgt), Target: side("c1", "shop", ref)})
			want := map[Pairing]Pairing{PairingReferenceOnly: PairingTargetOnly, PairingNotComparable: PairingNotComparable}[tt.pairing]
			if got := rowNames(mirrored)["Deployment/api"]; got != want {
				t.Errorf("mirrored api = %s, want %s", got, want)
			}
			if mirrored.Reference.NamespaceState != tt.state {
				t.Errorf("mirrored reference = %+v", mirrored.Reference)
			}
			for _, w := range mirrored.Workloads {
				for _, reason := range w.Reasons {
					if reason != ReasonReferenceNamespaceNotFound && reason != ReasonReferenceNamespaceUnverified {
						t.Errorf("mirrored reason %s names the wrong side", reason)
					}
				}
			}
		})
	}
}

// Kinds are watched separately, so for a moment a new or deleted namespace
// can hold workloads without being listed.
func TestUnlistedNamespaceWithWorkloadsIsUnverified(t *testing.T) {
	state := clusterstate.NewClusterState("c2")
	state.Update(clusterstate.ClusterResources{Deployments: []*appsv1.Deployment{deployment("shop", "web")}})
	for _, kind := range readKinds {
		state.SetKindHealth(kind, clusterstate.AvailabilityCurrent, clusterstate.FailureNone)
	}
	ref := snapshot("c1", []any{deployment("shop", "api"), deployment("shop", "web")})
	r := mustCompare(t, Request{Reference: side("c1", "shop", ref), Target: side("c2", "shop", state.Publish())})
	wantRows(t, r, map[string]Pairing{"Deployment/api": PairingNotComparable, "Deployment/web": PairingPaired})
	if r.Target.NamespaceState != NamespaceUnverified || r.Workloads[1].Configuration != ConfigurationMatch {
		t.Errorf("result = %+v", r)
	}
}

// Last known workloads prove nothing about the namespace now, and their
// number is unknown.
func TestStaleWorkloadsDoNotVerifyANamespace(t *testing.T) {
	ref := snapshot("c1", []any{daemonSet("shop", "agent"), deployment("shop", "web")})
	tgt := snapshot("c2", []any{deployment("shop", "web")},
		availability(clusterstate.ResourceNamespaces, clusterstate.AvailabilityStale, clusterstate.FailureUnreachable),
		availability(clusterstate.ResourceDeployments, clusterstate.AvailabilityStale, clusterstate.FailureUnreachable))
	r := mustCompare(t, Request{Reference: side("c1", "shop", ref), Target: side("c2", "shop", tgt)})
	wantRows(t, r, map[string]Pairing{"DaemonSet/agent": PairingNotComparable, "Deployment/web": PairingPaired})
	if r.Target.NamespaceState != NamespaceUnverified || r.Target.WorkloadCount != nil {
		t.Errorf("target = %+v", r.Target)
	}
}

func TestTwoNonexistentNamespaces(t *testing.T) {
	snap := snapshot("c1", []any{deployment("shop", "api")})
	r := mustCompare(t, Request{Reference: side("c1", "a", snap), Target: side("c1", "b", snap)})
	if r.Reference.NamespaceState != NamespaceNotFound || r.Target.NamespaceState != NamespaceNotFound || len(r.Workloads) != 0 {
		t.Errorf("result = %+v", r)
	}
}
