package store

import (
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
)

// These tests pin incident identity across the move from name-derived to
// ownership-verified workload identity: verified standalone pods get their
// own Pod-scope key, every other pod keeps the legacy workload key, and
// records written before the change are neither rewritten nor reassigned.

var (
	standalone = ownership.Identity{Kind: ownership.KindPod, Evidence: ownership.Standalone}
	deployment = ownership.Identity{Kind: "Deployment", Name: "java-identity", Evidence: ownership.Controlled}
	instance   = ownership.Identity{Kind: "StatefulSet", Name: "prometheus", Evidence: ownership.Controlled}
	partialRS  = ownership.Identity{Kind: "ReplicaSet", Name: "api-7d8f9c6b5", Evidence: ownership.Partial}
	unknown    = ownership.Identity{Kind: ownership.KindPod, Evidence: ownership.Unknown, Gap: ownership.GapMalformedReference}
	unobserved = ownership.Identity{Kind: ownership.KindPod, Evidence: ownership.Unknown, Gap: ownership.GapPodUnobserved}
)

func TestIncidentFingerprintByOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, pod string
		id        ownership.Identity
		want      string
	}{
		{"standalone numeric suffix", "trace-lab-1796224596", standalone, "lab/Pod/trace-lab-1796224596/crash_loop"},
		{"standalone hash-like suffix", "trace-lab-5b7bdb96df-c74j4", standalone, "lab/Pod/trace-lab-5b7bdb96df-c74j4/crash_loop"},
		{"standalone no suffix", "missing-pvc-lab", standalone, "lab/Pod/missing-pvc-lab/crash_loop"},
		{"Deployment keeps its legacy key", "java-identity-5b7bdb96df-c74j4", deployment, "lab/Workload/java-identity/crash_loop"},
		{"StatefulSet stays instance-scoped", "prometheus-0", instance, "lab/Workload/prometheus-0/crash_loop"},
		{"partial chain keeps its legacy key", "api-7d8f9c6b5-x2k4q", partialRS, "lab/Workload/api/crash_loop"},
		// A pod whose own controller references are conflicting or malformed
		// is its own subject: the name-derived key would merge it with a
		// verified Deployment "api" (this was the legacy key before).
		{"untrustworthy ownership is Pod-scoped", "api-7d8f9c6b5-x2k4q", unknown, "lab/Pod/api-7d8f9c6b5-x2k4q/crash_loop"},
		{"unobserved pod keeps its legacy key", "api-7d8f9c6b5-x2k4q", unobserved, "lab/Workload/api/crash_loop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := IncidentFingerprint("lab", tc.pod, "CrashLoopBackOff", tc.id)
			if got != tc.want {
				t.Fatalf("IncidentFingerprint = %q, want %q", got, tc.want)
			}
			if IsPodFingerprint(got) != tc.id.PodScoped() {
				t.Fatalf("IsPodFingerprint(%q) = %v", got, !tc.id.PodScoped())
			}
		})
	}
}

func TestIncidentFingerprintNeverMergesStandalonePods(t *testing.T) {
	a := IncidentFingerprint("lab", "trace-lab-1796224596", IssueCrashLoop, standalone)
	b := IncidentFingerprint("lab", "trace-lab-1796224597", IssueCrashLoop, standalone)
	real := IncidentFingerprint("lab", "trace-lab-5b7bdb96df-c74j4", IssueCrashLoop, deployment)
	exact := IncidentFingerprint("lab", "trace-lab", IssueCrashLoop, standalone)
	if a == b || a == real || b == real || exact == WorkloadFingerprintForPod("lab", "trace-lab-5b7bdb96df-c74j4", IssueCrashLoop) {
		t.Fatalf("standalone pods merged: %q %q %q %q", a, b, real, exact)
	}
	if IsPodFingerprint("cluster/Node/worker-1/Ready") || IsPodFingerprint("lab/Workload/Pod/crash_loop") {
		t.Fatal("non-Pod fingerprints reported as Pod-scope")
	}
}

// TestIncidentIdentityUpgradeCompatibility replays history written with
// the legacy derivation, then the same workloads written with verified
// ownership, against one SQLite database.
func TestIncidentIdentityUpgradeCompatibility(t *testing.T) {
	s := openTestStore(t)
	const cluster = "opscart"
	legacy := func(pod string) IncidentData {
		return IncidentData{Fingerprint: WorkloadFingerprintForPod("lab", pod, IssueCrashLoop),
			Namespace: "lab", Resource: pod, IssueType: IssueCrashLoop, Severity: "critical"}
	}
	verified := func(pod string, id ownership.Identity) IncidentData {
		inc := legacy(pod)
		inc.Fingerprint = IncidentFingerprint("lab", pod, IssueCrashLoop, id)
		return inc
	}

	// Before: two standalone pods merge into one ambiguous record and a
	// real Deployment has its own record.
	before := []IncidentData{legacy("trace-lab-1796224596"), legacy("trace-lab-1796224597"), legacy("java-identity-5b7bdb96df-c74j4")}
	if err := s.UpsertIncidents(cluster, "scan-1", before); err != nil {
		t.Fatal(err)
	}
	ambiguousKey := WorkloadFingerprintForPod("lab", "trace-lab-1796224596", IssueCrashLoop)
	ambiguous, err := s.GetIncidentHistory(cluster, ambiguousKey)
	if err != nil || ambiguous == nil {
		t.Fatalf("legacy record: %+v, %v", ambiguous, err)
	}
	ambiguousResource := storedResource(t, s, cluster, ambiguousKey)
	deploymentKey := WorkloadFingerprintForPod("lab", "java-identity-5b7bdb96df-c74j4", IssueCrashLoop)
	deploymentBefore, _ := s.GetIncidentHistory(cluster, deploymentKey)

	// After: the same pods, plus a Deployment pod replaced by a rollout.
	after := []IncidentData{
		verified("trace-lab-1796224596", standalone),
		verified("trace-lab-1796224597", standalone),
		verified("java-identity-747697fdf7-wt929", deployment),
	}
	if err := s.UpsertIncidents(cluster, "scan-2", after); err != nil {
		t.Fatal(err)
	}

	t.Run("legitimate Deployment history continues across the rollout", func(t *testing.T) {
		got, err := s.GetIncidentHistory(cluster, deploymentKey)
		if err != nil || got == nil || got.Status != "active" || !got.FirstSeen.Equal(deploymentBefore.FirstSeen) {
			t.Fatalf("Deployment record = %+v, %v; want the same active record", got, err)
		}
		events, err := s.GetIncidentTimeline(cluster, deploymentKey)
		if err != nil || countEvents(events, "DETECTED") != 1 || countEvents(events, "RESOLVED") != 0 {
			t.Fatalf("Deployment journal = %+v, %v; want no artificial transitions", events, err)
		}
	})

	t.Run("standalone pods get separate records", func(t *testing.T) {
		a := storedResource(t, s, cluster, PodFingerprint("lab", "trace-lab-1796224596", IssueCrashLoop))
		b := storedResource(t, s, cluster, PodFingerprint("lab", "trace-lab-1796224597", IssueCrashLoop))
		if a != "trace-lab-1796224596" || b != "trace-lab-1796224597" {
			t.Fatalf("Pod-scope records name %q and %q", a, b)
		}
	})

	t.Run("ambiguous legacy record is preserved, not reassigned", func(t *testing.T) {
		got, err := s.GetIncidentHistory(cluster, ambiguousKey)
		if err != nil || got == nil || !got.FirstSeen.Equal(ambiguous.FirstSeen) || got.Status != "active" {
			t.Fatalf("legacy record after upgrade = %+v, %v; want it unchanged", got, err)
		}
		// Nothing assigned it to either pod's new record or rewrote it.
		if resource := storedResource(t, s, cluster, ambiguousKey); resource != ambiguousResource {
			t.Fatalf("legacy record resource = %q, want unchanged %q", resource, ambiguousResource)
		}
	})

	t.Run("ambiguous legacy record follows the normal absence lifecycle", func(t *testing.T) {
		if _, err := s.ResolveMissing(cluster, "scan-2"); err != nil {
			t.Fatal(err)
		}
		got, _ := s.GetIncidentHistory(cluster, ambiguousKey)
		if got == nil || got.Status != "active" {
			t.Fatalf("first absence resolved the legacy record: %+v", got)
		}
		events, _ := s.GetIncidentTimeline(cluster, ambiguousKey)
		if countEvents(events, "RESOLVED") != 0 {
			t.Fatalf("legacy record resolved without the absence duration: %+v", events)
		}
	})

	t.Run("identical fingerprints stay isolated by cluster", func(t *testing.T) {
		if err := s.UpsertIncidents("minikube", "scan-3", []IncidentData{verified("trace-lab-1796224596", standalone)}); err != nil {
			t.Fatal(err)
		}
		var rows int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE fingerprint = ?`,
			PodFingerprint("lab", "trace-lab-1796224596", IssueCrashLoop)).Scan(&rows); err != nil || rows != 2 {
			t.Fatalf("rows = %d, %v; want one per cluster", rows, err)
		}
	})
}

func storedResource(t *testing.T, s *SQLiteStore, cluster, fingerprint string) string {
	t.Helper()
	var resource string
	if err := s.db.QueryRow(`SELECT resource FROM incidents WHERE cluster = ? AND fingerprint = ?`,
		cluster, fingerprint).Scan(&resource); err != nil {
		t.Fatalf("read %s: %v", fingerprint, err)
	}
	return resource
}

func countEvents(events []IncidentEvent, eventType string) int {
	n := 0
	for _, e := range events {
		if e.EventType == eventType {
			n++
		}
	}
	return n
}
