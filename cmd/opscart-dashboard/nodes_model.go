package main

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
)

// Node readiness classes used for filtering, sorting and the status pill.
const (
	nodeStatusNotReady = "notready"
	nodeStatusUnknown  = "unknown"
	nodeStatusReady    = "ready"
)

// Condition states as reported by the kubelet. Absent is distinct from
// Unknown: Unknown is an affirmative kubelet/controller report, Absent means
// the node object carries no such condition at all.
const (
	condTrue    = "True"
	condFalse   = "False"
	condUnknown = "Unknown"
	condAbsent  = "Not reported"
)

var nodeConditionTypes = []struct {
	Type  corev1.NodeConditionType
	Label string
	// Abnormal is true for conditions where "True" is the abnormal state.
	Abnormal bool
}{
	{corev1.NodeReady, "Ready", false},
	{corev1.NodeMemoryPressure, "Memory pressure", true},
	{corev1.NodeDiskPressure, "Disk pressure", true},
	{corev1.NodePIDPressure, "PID pressure", true},
	{corev1.NodeNetworkUnavailable, "Network unavailable", true},
}

// resourcePressure lists the conditions that count as resource pressure.
// NetworkUnavailable is a networking fault, tracked separately.
var resourcePressure = map[corev1.NodeConditionType]bool{
	corev1.NodeMemoryPressure: true,
	corev1.NodeDiskPressure:   true,
	corev1.NodePIDPressure:    true,
}

// nodeCondition is one condition as the node reports it.
type nodeCondition struct {
	Type, Label, State, Tone string
	Reason, Transition       string
	Message                  boundedText
}

// nodeRow is one Kubernetes Node of one cluster. Nodes are always identified
// by Cluster plus Name: two clusters may legitimately own identically named
// nodes or pools.
type nodeRow struct {
	Cluster, ClusterLabel, Name, Pool string
	Zone, Kubelet, Age                string
	VMSize, Capacity, PoolMode        string
	Runtime                           string
	OSImage                           boundedText
	Status                            string
	Pressure                          []string
	NetworkDown                       bool
	Cordoned                          bool
	Conditions                        []nodeCondition
	Taints                            []boundedText
	Labels                            []boundedText
	CPU, Mem                          resourceShare
	Pods                              int
	// PodsListed is false when the scan has no per-node pod projection, so
	// the page can say placement detail is unavailable instead of "0 pods".
	PodsListed bool
	// LastKnown marks a row from a cluster that is not Reporting
	// (nodes_last_known.go).
	LastKnown bool
	scan      *clusterScan
}

func (n nodeRow) UnderPressure() bool { return len(n.Pressure) > 0 }

// buildNodeRows turns one cluster's scan into node rows. It reads only the
// already-acquired snapshot data: scan.nodes for conditions and metadata,
// scan.nodeInfos for the pool and request/allocatable figures.
func buildNodeRows(cluster string, scan *clusterScan, now time.Time) []nodeRow {
	if scan == nil {
		return nil
	}
	infos := make(map[string]models.NodeInfo, len(scan.nodeInfos))
	for _, info := range scan.nodeInfos {
		infos[info.Name] = info
	}
	rows := make([]nodeRow, 0, len(scan.nodes))
	for _, node := range scan.nodes {
		if node == nil {
			continue
		}
		info, hasInfo := infos[node.Name]
		rows = append(rows, buildNodeRow(cluster, scan, node, info, hasInfo, now))
	}
	return rows
}

func buildNodeRow(cluster string, scan *clusterScan, node *corev1.Node,
	info models.NodeInfo, hasInfo bool, now time.Time) nodeRow {
	row := nodeRow{
		Cluster: cluster, ClusterLabel: displayName(cluster), Name: node.Name,
		Pool: "Unknown", Zone: "Not reported", Age: "Unknown", scan: scan,
		Kubelet:  orNotReported(node.Status.NodeInfo.KubeletVersion),
		OSImage:  bound(orNotReported(node.Status.NodeInfo.OSImage), 60),
		Runtime:  runtimeLabel(node.Status.NodeInfo.ContainerRuntimeVersion),
		Cordoned: node.Spec.Unschedulable,
		Taints:   formatTaints(node.Spec.Taints),
		Labels:   allowedNodeLabels(node.Labels),
		VMSize:   nodeVMSize(node.Labels),
		Capacity: nodeCapacityClass(node.Labels),
		PoolMode: nodePoolMode(node.Labels),
	}
	if !node.CreationTimestamp.IsZero() {
		row.Age = humanNodeAge(now.Sub(node.CreationTimestamp.Time))
	}
	if hasInfo {
		row.Pool = defaultNodePoolDisplayName
		if info.NodePool != "" {
			row.Pool = info.NodePool
		}
		if info.Zone != "" {
			row.Zone = info.Zone
		}
	}
	row.CPU = cpuShare(info.CPURequested, info.CPUCapacity, hasInfo)
	row.Mem = memShare(info.MemGBRequested, info.MemGBCapacity, hasInfo)
	row.Conditions = buildNodeConditions(node)
	row.Status, row.Pressure, row.NetworkDown = classifyNode(row.Conditions)
	if scan.nodePods != nil {
		row.Pods, row.PodsListed = len(scan.nodePods[node.Name]), true
	} else {
		row.Pods = scan.nodePodCounts[node.Name]
	}
	return row
}

func buildNodeConditions(node *corev1.Node) []nodeCondition {
	byType := make(map[corev1.NodeConditionType]corev1.NodeCondition, len(node.Status.Conditions))
	for _, c := range node.Status.Conditions {
		byType[c.Type] = c
	}
	out := make([]nodeCondition, 0, len(nodeConditionTypes))
	for _, def := range nodeConditionTypes {
		c, ok := byType[def.Type]
		cond := nodeCondition{Type: string(def.Type), Label: def.Label, State: condAbsent, Tone: "muted",
			Transition: "Not reported"}
		if ok {
			cond.State = conditionState(c.Status)
			cond.Reason = c.Reason
			cond.Message = bound(c.Message, 140)
			if !c.LastTransitionTime.IsZero() {
				cond.Transition = c.LastTransitionTime.UTC().Format("2006-01-02 15:04:05 UTC")
			}
			cond.Tone = conditionTone(cond.State, def.Abnormal)
		}
		out = append(out, cond)
	}
	return out
}

func conditionState(status corev1.ConditionStatus) string {
	switch status {
	case corev1.ConditionTrue:
		return condTrue
	case corev1.ConditionFalse:
		return condFalse
	default:
		return condUnknown
	}
}

func conditionTone(state string, pressure bool) string {
	switch {
	case state == condUnknown:
		return "warn"
	case (state == condTrue) == pressure:
		return "bad"
	default:
		return "good"
	}
}

// classifyNode derives readiness from the Ready condition alone and returns
// the resource-pressure conditions that are affirmatively True, plus whether
// NetworkUnavailable is True. Readiness, pressure, network and scheduling stay
// independent: a cordoned or pressured node can be Ready.
func classifyNode(conds []nodeCondition) (status string, pressure []string, network bool) {
	status = nodeStatusUnknown
	for _, c := range conds {
		switch {
		case c.Type == string(corev1.NodeReady):
			switch c.State {
			case condTrue:
				status = nodeStatusReady
			case condFalse:
				status = nodeStatusNotReady
			}
		case c.Type == string(corev1.NodeNetworkUnavailable):
			network = c.State == condTrue
		case c.State == condTrue && resourcePressure[corev1.NodeConditionType(c.Type)]:
			pressure = append(pressure, c.Type)
		}
	}
	return status, pressure, network
}

func orNotReported(s string) string {
	if strings.TrimSpace(s) == "" {
		return "Not reported"
	}
	return s
}

// runtimeLabel renders "containerd://1.7.2" as "containerd 1.7.2".
func runtimeLabel(version string) string {
	if version == "" {
		return "Not reported"
	}
	if name, ver, ok := strings.Cut(version, "://"); ok {
		return name + " " + ver
	}
	return version
}

func humanNodeAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d >= 24*time.Hour {
		days := int(d.Hours() / 24)
		return fmt.Sprintf("%d day%s", days, pluralS(days))
	}
	return humanAge(d)
}

func formatTaints(taints []corev1.Taint) []boundedText {
	out := make([]string, 0, len(taints))
	for _, t := range taints {
		s := t.Key
		if t.Value != "" {
			s += "=" + t.Value
		}
		out = append(out, s+":"+string(t.Effect))
	}
	sort.Strings(out)
	return boundAll(out, 60)
}

// nodeLabelAllowlist is the set of non-sensitive scheduling and topology
// labels shown in node details. Arbitrary labels can carry internal naming,
// so nothing outside this list (and the role prefix) is displayed.
var nodeLabelAllowlist = []string{
	"kubernetes.io/arch", "kubernetes.io/os", "kubernetes.io/hostname",
	"node.kubernetes.io/instance-type", "topology.kubernetes.io/region",
	"topology.kubernetes.io/zone", "kubernetes.azure.com/agentpool",
	"eks.amazonaws.com/nodegroup", "cloud.google.com/gke-nodepool",
	"karpenter.sh/nodepool",
}

const nodeRoleLabelPrefix = "node-role.kubernetes.io/"

func allowedNodeLabels(labels map[string]string) []boundedText {
	var out []string
	for _, key := range nodeLabelAllowlist {
		if v, ok := labels[key]; ok {
			out = append(out, key+"="+v)
		}
	}
	var roles []string
	for key := range labels {
		if role, ok := strings.CutPrefix(key, nodeRoleLabelPrefix); ok && role != "" {
			roles = append(roles, "role="+role)
		}
	}
	sort.Strings(roles)
	return boundAll(append(out, roles...), 60)
}

// defaultNodePoolDisplayName names nodes whose pool label is absent. It is
// shared with Node Optimization.
const defaultNodePoolDisplayName = "default"

func (n nodeRow) StatusLabel() string {
	label := "Unknown"
	switch n.Status {
	case nodeStatusReady:
		label = "Ready"
	case nodeStatusNotReady:
		label = "Not ready"
	}
	if n.LastKnown {
		return label + lastKnownSuffix
	}
	return label
}

func (n nodeRow) StatusTone() string {
	tone := "warn"
	switch n.Status {
	case nodeStatusReady:
		tone = "good"
	case nodeStatusNotReady:
		tone = "bad"
	}
	if n.LastKnown {
		return mutedIfGood(tone)
	}
	return tone
}

func (n nodeRow) SchedulingLabel() string {
	if n.Cordoned {
		return "Disabled (cordoned)"
	}
	return "Enabled"
}
