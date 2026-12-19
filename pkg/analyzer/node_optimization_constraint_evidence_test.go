package analyzer

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// sharedUnsupportedVolumePool is one pool of nodeCount nodes whose podCount
// Pods all mount one of claimCount unknown-driver RWX claims spread over
// several namespaces.
func sharedUnsupportedVolumePool(nodeCount, podCount, claimCount int) storageFixtureCluster {
	var c storageFixtureCluster
	for i := 0; i < nodeCount; i++ {
		info, node := storageFixtureNode(fmt.Sprintf("node-%04d", i), "user", "Standard_D8s_v5", fmt.Sprintf("region-1-%d", i%3+1), 8, 32, 110)
		c.infos, c.nodes = append(c.infos, info), append(c.nodes, node)
	}
	for i := 0; i < claimCount; i++ {
		claim, volume := storageFixtureAzureFileCSI(fmt.Sprintf("ns-%02d", i%7), fmt.Sprintf("claim-%03d", i), fmt.Sprintf("pv-%03d", i))
		volume.Spec.CSI.Driver = "storage.example.test"
		c.claims, c.volumes = append(c.claims, claim), append(c.volumes, volume)
	}
	for i := 0; i < podCount; i++ {
		claim := i % claimCount
		c.pods = append(c.pods, storageFixturePod(fmt.Sprintf("ns-%02d", claim%7), fmt.Sprintf("pod-%05d", i), c.nodes[i%nodeCount].Name, 10, 16<<20, fmt.Sprintf("claim-%03d", claim)))
	}
	return c
}

func TestConstraintEvidenceGroupsRepeatedObservations(t *testing.T) {
	_, recommendations := sharedUnsupportedVolumePool(20, 5000, 50).run()
	recommendation := storageFixtureRecommendation(recommendations, "user")
	evidence := recommendation.Constraints
	group := onlyGroup(t, recommendation)
	if evidence.AffectedPodCount != 5000 || evidence.ClaimCount != 50 || evidence.VolumeCount != 50 {
		t.Fatalf("evidence counts = %d Pods / %d PVCs / %d PVs, want 5000/50/50", evidence.AffectedPodCount, evidence.ClaimCount, evidence.VolumeCount)
	}
	if group.PodCount != 5000 || group.ClaimCount != 50 || group.VolumeCount != 50 ||
		len(group.Examples) != nodeOptimizationConstraintExampleLimit || group.OmittedExampleCount != 5000-nodeOptimizationConstraintExampleLimit ||
		!group.Truncated || !evidence.Truncated {
		t.Fatalf("group = %#v, want 5000 Pods with bounded, truncated examples", group)
	}
	if group.Examples[0].Pod != "ns-00/pod-00000" {
		t.Fatalf("first example = %#v, want the lexically smallest Pod", group.Examples[0])
	}
	if len(recommendation.Blockers) != 1 || recommendation.Blockers[0].Code != "pvc_storage_mobility_unproven" ||
		!strings.Contains(recommendation.Blockers[0].Message, "5000 Pods use storage constraints") {
		t.Fatalf("blockers = %#v, want one bounded storage blocker", recommendation.Blockers)
	}
}

func TestConstraintEvidenceRetainedSizeIsBounded(t *testing.T) {
	size := func(pods int) int {
		summary, recommendations := sharedUnsupportedVolumePool(20, pods, 50).run()
		raw, err := json.Marshal(struct {
			Warnings    []string
			Constraints NodeOptimizationConstraintEvidence
			Blockers    []NodeOptimizationRecommendationReason
		}{summary.Warnings, recommendations[0].Constraints, recommendations[0].Blockers})
		if err != nil {
			t.Fatal(err)
		}
		return len(raw)
	}
	small, large := size(1000), size(5000)
	if large > 4096 || large-small > 16 {
		t.Fatalf("retained diagnostic size = %d bytes at 1000 Pods and %d at 5000, want bounded and independent of Pod count", small, large)
	}
}

func TestConstraintEvidenceIsDeterministicAcrossInputOrder(t *testing.T) {
	c := syntheticAKSStorageCluster()
	// Add a second unsupported group in the user pool so ordering matters.
	for i := 0; i < 6; i++ {
		claim, volume := storageFixtureAzureDisk(fmt.Sprintf("team-%d", i%3), fmt.Sprintf("disk-%d", i), fmt.Sprintf("pv-disk-%d", i), "region-1-1")
		c.addStorage(claim, volume)
		c.pods = append(c.pods, storageFixturePod(fmt.Sprintf("team-%d", i%3), fmt.Sprintf("db-%d", i), fmt.Sprintf("aks-user-%02d", i%5), 200, 1<<30, fmt.Sprintf("disk-%d", i)))
	}
	_, forward := c.run()

	random := rand.New(rand.NewSource(7))
	for trial := 0; trial < 5; trial++ {
		shuffled := c
		shuffled.pods = append([]corev1.Pod(nil), c.pods...)
		shuffled.claims = append([]corev1.PersistentVolumeClaim(nil), c.claims...)
		shuffled.volumes = append([]corev1.PersistentVolume(nil), c.volumes...)
		random.Shuffle(len(shuffled.pods), func(i, j int) { shuffled.pods[i], shuffled.pods[j] = shuffled.pods[j], shuffled.pods[i] })
		random.Shuffle(len(shuffled.claims), func(i, j int) { shuffled.claims[i], shuffled.claims[j] = shuffled.claims[j], shuffled.claims[i] })
		random.Shuffle(len(shuffled.volumes), func(i, j int) { shuffled.volumes[i], shuffled.volumes[j] = shuffled.volumes[j], shuffled.volumes[i] })
		if _, got := shuffled.run(); !reflect.DeepEqual(got, forward) {
			t.Fatalf("trial %d: recommendations differ by input order", trial)
		}
	}
	user := storageFixtureRecommendation(forward, "user")
	if group := onlyGroup(t, user); group.PodCount != 6 || group.ClaimCount != 6 || group.VolumeCount != 6 {
		t.Fatalf("user group = %#v, want six distinct Azure Disk Pods, claims and volumes", group)
	}
}

func TestConstraintCollectorBoundsGroupsDeterministically(t *testing.T) {
	type entry struct {
		pod   string
		issue nodeOptimizationConstraintIssue
	}
	var entries []entry
	for i := 0; i < 400; i++ {
		// 400 distinct constraints, the i-th affecting i%7+1 Pods.
		for p := 0; p <= i%7; p++ {
			entries = append(entries, entry{
				pod:   fmt.Sprintf("ns/pod-%03d-%d", i, p),
				issue: *schedulingConstraintIssue("scheduling_constraint_unsupported", fmt.Sprintf("constraint %03d is not modeled", i)),
			})
		}
	}
	collect := func(order []entry) (NodeOptimizationConstraintEvidence, []string) {
		collector := newNodeOptimizationConstraintCollector()
		for _, e := range order {
			issue := e.issue
			collector.add(e.pod, &issue)
		}
		return collector.evidence(), collector.poolWarnings("user")
	}
	want, wantWarnings := collect(entries)
	if len(want.Groups) != nodeOptimizationConstraintGroupLimit || want.UntrackedPodCount == 0 || want.OmittedGroupCount == 0 || !want.Truncated {
		t.Fatalf("evidence = %d groups, %d untracked Pods, %d omitted groups; want bounded and truncated", len(want.Groups), want.UntrackedPodCount, want.OmittedGroupCount)
	}
	total := want.OmittedGroupPodCount + want.UntrackedPodCount
	for _, group := range want.Groups {
		total += group.PodCount
	}
	if total != len(entries) || want.AffectedPodCount != len(entries) {
		t.Fatalf("counted %d of %d Pods", total, len(entries))
	}
	random := rand.New(rand.NewSource(11))
	for trial := 0; trial < 10; trial++ {
		shuffled := append([]entry(nil), entries...)
		random.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if got, warnings := collect(shuffled); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(warnings, wantWarnings) {
			t.Fatalf("trial %d: grouped evidence depends on input order", trial)
		}
	}
}

func TestConstraintEvidenceBoundsLongText(t *testing.T) {
	collector := newNodeOptimizationConstraintCollector()
	collector.add("ns/pod", schedulingConstraintIssue("scheduling_constraint_unsupported", strings.Repeat("é", 1000)).withDetail(strings.Repeat("x", 5000)))
	group := collector.evidence().Groups[0]
	if len(group.Constraint) > nodeOptimizationConstraintTextLimit+len("…") || len(group.Examples[0].Detail) > nodeOptimizationConstraintTextLimit+len("…") {
		t.Fatalf("retained text = %d / %d bytes, want bounded", len(group.Constraint), len(group.Examples[0].Detail))
	}
	if !strings.HasSuffix(group.Constraint, "…") || strings.ContainsRune(group.Constraint, '\uFFFD') {
		t.Fatalf("constraint = %q, want a valid truncated string", group.Constraint)
	}
}

func TestConstraintEvidenceKeepsStorageAndSchedulingCodesApart(t *testing.T) {
	c := azureFilesTestPool()
	c.addStorage(storageFixtureAzureDisk("orders", "disk", "pv-disk", "region-1-1"))
	c.pods = append(c.pods, storageFixturePod("orders", "db-0", "user-a", 500, 1<<30, "disk"))
	custom := storageFixturePod("orders", "batch", "user-b", 500, 1<<30)
	custom.Spec.SchedulerName = "batch-scheduler"
	c.pods = append(c.pods, custom)
	_, recommendations := c.run()
	recommendation := storageFixtureRecommendation(recommendations, "user")
	codes := make([]string, 0, len(recommendation.Blockers))
	for _, blocker := range recommendation.Blockers {
		codes = append(codes, blocker.Code)
	}
	if strings.Join(codes, ",") != "pvc_storage_mobility_unproven,unsupported_hard_scheduling_constraint" {
		t.Fatalf("blocker codes = %v, want one storage and one scheduling blocker", codes)
	}
	if len(recommendation.Constraints.Groups) != 2 || recommendation.Evidence.UnsupportedConstraintPodCount != 2 {
		t.Fatalf("constraints = %#v, want two groups covering two Pods", recommendation.Constraints)
	}
	for _, result := range recommendation.CheckResults {
		if result.Check == NodeOptimizationCheckSupportedSemantics && result.Outcome != NodeOptimizationCheckUnsupported {
			t.Fatalf("semantics outcome = %q, want unsupported", result.Outcome)
		}
	}
}
