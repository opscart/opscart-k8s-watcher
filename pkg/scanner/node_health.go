package scanner

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/kube"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	nodeIncidentScope = "cluster"
	// fallbackNodeConditionSeverity is used only for a condition type
	// models.NodeConditionSeverity doesn't recognize, so persistence never
	// fails outright on an unexpected/future condition type. It must not be
	// used for any condition the classifier already knows about — those
	// take their real severity below.
	fallbackNodeConditionSeverity = "low"
)

type nodeConditionDetails struct {
	NodeName             string                      `json:"node_name"`
	NodePool             string                      `json:"node_pool,omitempty"`
	ConditionType        string                      `json:"condition_type"`
	ConditionStatus      string                      `json:"condition_status"`
	Reason               string                      `json:"reason,omitempty"`
	Message              string                      `json:"message,omitempty"`
	LastTransitionTime   time.Time                   `json:"last_transition_time"`
	CorrelationSemantics string                      `json:"correlation_semantics"`
	CorrelatedWorkloads  []models.CorrelatedWorkload `json:"correlated_workloads"`
}

// NodeConditionIncidents converts current Node findings to the existing store
// write model. Callers must include these in their scan-wide incident batch;
// lifecycle transitions remain the responsibility of UpsertIncidents and the
// scan's single ResolveMissing call.
func NodeConditionIncidents(findings []models.NodeConditionFinding) []store.IncidentData {
	incidents := make([]store.IncidentData, 0, len(findings))
	for _, finding := range findings {
		details, _ := json.Marshal(nodeConditionDetails{
			NodeName:             finding.NodeName,
			NodePool:             finding.NodePool,
			ConditionType:        finding.ConditionType,
			ConditionStatus:      finding.ConditionStatus,
			Reason:               finding.Reason,
			Message:              finding.Message,
			LastTransitionTime:   finding.LastTransitionTime,
			CorrelationSemantics: "correlated_by_node_placement",
			CorrelatedWorkloads:  finding.CorrelatedWorkloads,
		})
		// Persisted severity must match what the War Room already displays
		// for this same finding (models.NodeConditionSeverity — see
		// nodeWarRoomSeverity in the dashboard). A Ready=False node shown
		// as critical live must not be persisted as "low"; that silently
		// corrupts incident listings, historical counts, and scoring that
		// read the stored value instead of re-deriving it.
		severity, ok := models.NodeConditionSeverity(finding.ConditionType)
		if !ok {
			severity = fallbackNodeConditionSeverity
		}
		incidents = append(incidents, store.IncidentData{
			Fingerprint: store.Fingerprint(nodeIncidentScope, "Node", finding.NodeName, finding.ConditionType),
			Namespace:   "",
			Resource:    finding.NodeName,
			IssueType:   finding.ConditionType,
			Severity:    severity,
			DetailsJSON: string(details),
		})
	}
	return incidents
}

// FindNodeHealthConditions collects the current cluster-wide Node and Pod
// snapshots and returns unhealthy Node conditions with placement correlation.
// It has no persistence or presentation side effects.
func (s *Scanner) FindNodeHealthConditions() ([]models.NodeConditionFinding, error) {
	return s.findNodeHealthConditions(nil, nil, false)
}

// FindNodeHealthConditionsWithSnapshot reuses a previously retrieved,
// genuinely cluster-wide Pod and Job snapshot (e.g. from
// FindEmergencyIssues' PodSnapshot/JobSnapshot) instead of re-fetching Pods
// and Jobs when unhealthy Node conditions are found. Nodes are always
// fetched fresh here regardless -- Node data isn't otherwise available to
// callers of this package the way Pods and Jobs are, and Node lists are
// typically small, so there is no redundant fetch worth avoiding for them.
func (s *Scanner) FindNodeHealthConditionsWithSnapshot(pods []corev1.Pod, jobs []batchv1.Job) ([]models.NodeConditionFinding, error) {
	return s.findNodeHealthConditions(pods, jobs, true)
}

func (s *Scanner) findNodeHealthConditions(pods []corev1.Pod, jobs []batchv1.Job, useSnapshot bool) ([]models.NodeConditionFinding, error) {
	nodes, err := s.clientset.CoreV1().Nodes().List(s.ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list nodes: %w", err)
	}
	s.nodes = nodes.Items
	findings := DetectUnhealthyNodeConditions(nodes.Items)
	if len(findings) == 0 {
		return findings, nil
	}
	if useSnapshot {
		return CorrelateNodeWorkloads(findings, pods, jobs), nil
	}
	podList, err := s.clientset.CoreV1().Pods("").List(s.ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list pods for node correlation: %w", err)
	}
	var jobEvidence []*batchv1.Job
	if s.jobOwnerIndex("") != nil {
		jobEvidence = jobPointers(s.jobs)
	}
	return correlateNodeWorkloadsWithOwners(findings, podList.Items, ownership.NewIndex(nil, jobEvidence)), nil
}

// NodeSnapshot returns a copy of the Node snapshot most recently retrieved by
// FindNodeHealthConditions, so other scan-pipeline consumers (e.g. Node
// Optimization scheduling evidence) can reuse it instead of listing Nodes
// again. It is nil until FindNodeHealthConditions has been called.
func (s *Scanner) NodeSnapshot() []corev1.Node {
	return append([]corev1.Node(nil), s.nodes...)
}

// AnalyzeNodeHealth is FindNodeHealthConditions' Kubernetes-free counterpart
// (docs/08 Phase 4D.2): the same unhealthy-condition detection and workload
// correlation, from already-observed nodes/pods/jobs instead of the
// Scanner's own LIST calls. It performs no Kubernetes API reads, no
// persistence, and no presentation work, and produces equivalent findings
// to FindNodeHealthConditions for equivalent inputs.
//
// owners supplies the ReplicaSet and Job evidence for workload ownership
// (ownership.Resolve): Job -> CronJob and ReplicaSet -> Deployment are
// followed only through those objects, never inferred from pod names. A nil
// owners attributes such pods to their verified ReplicaSet or Job.
//
// FindNodeHealthConditions is intentionally NOT rewritten to call this: its
// own "skip the Pods LIST entirely when there are no unhealthy findings"
// behavior is a genuine Kubernetes API-call avoidance that only makes sense
// when pods/jobs would otherwise require a live List call. Here, pods and
// jobs are already in the caller's memory (a ClusterSnapshot) either way, so
// the same short-circuit below is a compute shortcut only, not something to
// preserve at the cost of two divergent algorithms.
func AnalyzeNodeHealth(nodes []corev1.Node, pods []corev1.Pod, owners *ownership.Index) []models.NodeConditionFinding {
	findings := DetectUnhealthyNodeConditions(nodes)
	if len(findings) == 0 {
		return findings
	}
	return correlateNodeWorkloadsWithOwners(findings, pods, owners)
}

// DetectUnhealthyNodeConditions returns one finding per unhealthy Kubernetes
// Node condition. It preserves the condition evidence without inferring a
// cause (including for NetworkUnavailable).
func DetectUnhealthyNodeConditions(nodes []corev1.Node) []models.NodeConditionFinding {
	var findings []models.NodeConditionFinding
	for _, node := range nodes {
		for _, condition := range node.Status.Conditions {
			if !isUnhealthyNodeCondition(condition) {
				continue
			}
			findings = append(findings, models.NodeConditionFinding{
				NodeName:           node.Name,
				NodePool:           kube.NodePoolName(node),
				ConditionType:      string(condition.Type),
				ConditionStatus:    string(condition.Status),
				Reason:             condition.Reason,
				Message:            condition.Message,
				LastTransitionTime: condition.LastTransitionTime.Time,
			})
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].NodeName != findings[j].NodeName {
			return findings[i].NodeName < findings[j].NodeName
		}
		return findings[i].ConditionType < findings[j].ConditionType
	})
	return findings
}

func isUnhealthyNodeCondition(condition corev1.NodeCondition) bool {
	switch condition.Type {
	case corev1.NodeReady:
		return condition.Status == corev1.ConditionFalse || condition.Status == corev1.ConditionUnknown
	case corev1.NodeDiskPressure, corev1.NodeMemoryPressure, corev1.NodePIDPressure, corev1.NodeNetworkUnavailable:
		return condition.Status == corev1.ConditionTrue
	default:
		return false
	}
}

// CorrelateNodeWorkloads attaches pods to findings solely by current
// spec.nodeName placement. Unscheduled pods are intentionally ignored. Jobs
// supply Job-to-CronJob ownership; without ReplicaSet evidence a
// ReplicaSet-controlled pod is attributed to its ReplicaSet.
func CorrelateNodeWorkloads(findings []models.NodeConditionFinding, pods []corev1.Pod, jobs []batchv1.Job) []models.NodeConditionFinding {
	return correlateNodeWorkloadsWithOwners(findings, pods, ownership.NewIndex(nil, jobPointers(jobs)))
}

func jobPointers(jobs []batchv1.Job) []*batchv1.Job {
	if jobs == nil {
		return nil
	}
	out := make([]*batchv1.Job, len(jobs))
	for i := range jobs {
		out[i] = &jobs[i]
	}
	return out
}

func correlateNodeWorkloadsWithOwners(findings []models.NodeConditionFinding, pods []corev1.Pod, owners *ownership.Index) []models.NodeConditionFinding {
	result := append([]models.NodeConditionFinding(nil), findings...)
	byNode := make(map[string]map[models.CorrelatedWorkload]int)
	for _, pod := range pods {
		if pod.Spec.NodeName == "" {
			continue
		}
		workload := correlatedWorkloadForPod(pod, owners)
		if byNode[pod.Spec.NodeName] == nil {
			byNode[pod.Spec.NodeName] = make(map[models.CorrelatedWorkload]int)
		}
		byNode[pod.Spec.NodeName][workload]++
	}

	for i := range result {
		counts := byNode[result[i].NodeName]
		workloads := make([]models.CorrelatedWorkload, 0, len(counts))
		for workload, count := range counts {
			workload.PodCount = count
			workloads = append(workloads, workload)
		}
		sort.Slice(workloads, func(i, j int) bool {
			if workloads[i].Namespace != workloads[j].Namespace {
				return workloads[i].Namespace < workloads[j].Namespace
			}
			if workloads[i].Kind != workloads[j].Kind {
				return workloads[i].Kind < workloads[j].Kind
			}
			return workloads[i].Name < workloads[j].Name
		})
		result[i].CorrelatedWorkloads = workloads
	}
	return result
}

// correlatedWorkloadForPod names the pod's verified workload. A standalone
// pod, or one whose ownership is unknown, is named as the Pod itself.
func correlatedWorkloadForPod(pod corev1.Pod, owners *ownership.Index) models.CorrelatedWorkload {
	id := owners.Resolve(&pod)
	return models.CorrelatedWorkload{Namespace: pod.Namespace, Kind: id.Kind, Name: id.Name}
}
