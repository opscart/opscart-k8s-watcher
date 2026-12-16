package main

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func rowFor(t *testing.T, nodes ...*corev1.Node) nodeRow {
	t.Helper()
	scan := fxScan(nodes, nil, nil)
	rows := buildNodeRows("c", scan, fixtureNow)
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	return rows[0]
}

func TestNodeConditionsDistinguishTrueFalseUnknownAbsent(t *testing.T) {
	node := fxNode("n", fxCondition(corev1.NodeDiskPressure, corev1.ConditionUnknown,
		"NodeStatusUnknown", "kubelet stopped posting"),
		fxCondition(corev1.NodeMemoryPressure, corev1.ConditionTrue, "Low", "low memory"))
	states := map[string]string{}
	for _, c := range rowFor(t, node).Conditions {
		states[c.Type] = c.State + "/" + c.Tone
	}
	want := map[string]string{
		"Ready": "True/good", "MemoryPressure": "True/bad", "DiskPressure": "Unknown/warn",
		"PIDPressure": "False/good", "NetworkUnavailable": "Not reported/muted",
	}
	for k, v := range want {
		if states[k] != v {
			t.Errorf("%s = %s, want %s", k, states[k], v)
		}
	}
}

func TestNodeReadinessIsSeparateFromSchedulingAndPressure(t *testing.T) {
	cordonedPressured := fxNode("n", func(n *corev1.Node) { n.Spec.Unschedulable = true },
		fxCondition(corev1.NodeDiskPressure, corev1.ConditionTrue, "", ""))
	row := rowFor(t, cordonedPressured)
	if row.Status != nodeStatusReady || !row.Cordoned || !row.UnderPressure() || row.SchedulingLabel() == "Enabled" {
		t.Fatalf("row = %+v", row)
	}
	notReady := rowFor(t, fxNode("n", fxCondition(corev1.NodeReady, corev1.ConditionFalse,
		"KubeletNotReady", "")))
	unknown := rowFor(t, fxNode("n", fxCondition(corev1.NodeReady, corev1.ConditionUnknown, "", "")))
	absent := rowFor(t, fxNode("n", func(n *corev1.Node) { n.Status.Conditions = nil }))
	if notReady.Status != nodeStatusNotReady || unknown.Status != nodeStatusUnknown || absent.Status != nodeStatusUnknown {
		t.Fatalf("statuses: %s %s %s", notReady.Status, unknown.Status, absent.Status)
	}
	if absent.StatusLabel() != "Unknown" || absent.StatusTone() == "good" {
		t.Fatal("missing Ready evidence must never read as healthy")
	}
}

func TestNodeMissingEvidenceIsExplicit(t *testing.T) {
	bare := fxNode("n", func(n *corev1.Node) {
		n.Status.NodeInfo = corev1.NodeSystemInfo{}
		n.CreationTimestamp.Time = time.Time{}
		n.Labels = nil
	})
	row := rowFor(t, bare)
	for name, got := range map[string]string{"kubelet": row.Kubelet, "runtime": row.Runtime,
		"os":   row.OSImage.Short,
		"zone": row.Zone} {
		if got != "Not reported" {
			t.Errorf("%s = %q, want Not reported", name, got)
		}
	}
	if row.Age != "Unknown" || row.Pool != "Unknown" || row.CPU.Known() || row.Mem.Known() {
		t.Fatalf("pool/age/capacity must be unknown without evidence: %+v", row)
	}
}

func TestNodeLabelsAreAllowlisted(t *testing.T) {
	node := fxNode("n", func(n *corev1.Node) {
		n.Labels = map[string]string{
			"kubernetes.io/arch": "arm64", "node-role.kubernetes.io/control-plane": "",
			"internal.example/owner": "team-secret", "password": "hunter2",
		}
	})
	joined := ""
	for _, l := range rowFor(t, node).Labels {
		joined += l.Full + ";"
	}
	if !strings.Contains(joined, "kubernetes.io/arch=arm64") || !strings.Contains(joined,
		"role=control-plane") {
		t.Fatalf("allowlisted labels missing: %s", joined)
	}
	if strings.Contains(joined, "team-secret") || strings.Contains(joined, "hunter2") {
		t.Fatalf("non-allowlisted label leaked: %s", joined)
	}
}

func TestNodeTaintsRuntimeAndLongValuesAreBounded(t *testing.T) {
	long := strings.Repeat("x", 300)
	node := fxNode("n", func(n *corev1.Node) {
		n.Spec.Taints = []corev1.Taint{{Key: "dedicated", Value: "gpu",
			Effect: corev1.TaintEffectNoSchedule}, {Key: long, Effect: corev1.TaintEffectNoExecute}}
		n.Status.NodeInfo.OSImage = long
		n.Status.Conditions = append(n.Status.Conditions,
			corev1.NodeCondition{Type: corev1.NodeNetworkUnavailable, Status: corev1.ConditionTrue,
				Message: long})
	})
	row := rowFor(t, node)
	if row.Runtime != "containerd 1.7.2" {
		t.Fatalf("runtime = %q", row.Runtime)
	}
	if row.Taints[0].Full != "dedicated=gpu:NoSchedule" && row.Taints[1].Full != "dedicated=gpu:NoSchedule" {
		t.Fatalf("taints = %+v", row.Taints)
	}
	if !row.OSImage.Long || len(row.OSImage.Short) >= len(row.OSImage.Full) || row.OSImage.Full != long {
		t.Fatalf("long OS image must be truncated but fully retrievable: %+v", row.OSImage)
	}
	last := row.Conditions[len(row.Conditions)-1]
	if !last.Message.Long || last.Message.Full != long {
		t.Fatalf("condition message must be bounded: %+v", last.Message)
	}
}

func TestNodePodCountFallsBackWithoutProjection(t *testing.T) {
	scan := fxScan([]*corev1.Node{fxNode("n")}, nil, nil)
	scan.nodePods, scan.nodePodCounts = nil, map[string]int{"n": 9}
	row := buildNodeRows("c", scan, fixtureNow)[0]
	if row.Pods != 9 || row.PodsListed {
		t.Fatalf("pods=%d listed=%v", row.Pods, row.PodsListed)
	}
}
