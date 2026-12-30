package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"
)

// investigationFocus is the operator's explicit choice on the Evidence page: which
// container's log, and its current or previous run. The zero value keeps the
// automatic container and run selection. A container the page merely shows by
// default is not a choice, and the page does not submit it.
type investigationFocus struct {
	Container string
	Run       string // "", "current" or "previous"
}

var (
	errFocusContainerUnknown  = errors.New("container not found in the pod")
	errFocusContainerExcluded = errors.New("container logs are excluded from AI evidence")
	errFocusRunUnavailable    = errors.New("previous run unavailable for the container")
	errAnalysesBusy           = errors.New("other log analyses are running")
)

// focusedLogTarget finds a named container, init or regular, with its own status.
func focusedLogTarget(pod *corev1.Pod, name string) (*corev1.Container, *corev1.ContainerStatus, bool) {
	for i := range pod.Spec.InitContainers {
		if pod.Spec.InitContainers[i].Name == name {
			return &pod.Spec.InitContainers[i], containerStatusNamed(pod.Status.InitContainerStatuses, name), true
		}
	}
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			return &pod.Spec.Containers[i], containerStatusNamed(pod.Status.ContainerStatuses, name), true
		}
	}
	return nil, nil, false
}

func containerStatusNamed(statuses []corev1.ContainerStatus, name string) *corev1.ContainerStatus {
	for i := range statuses {
		if statuses[i].Name == name {
			return &statuses[i]
		}
	}
	return nil
}

// Supplement the incident snapshot only during an operator-requested investigation.
// All names passed to the API come from the server selection or the live Pod manifest.
func (srv *server) collectInvestigationEvidence(ctx context.Context, cluster string, scan *clusterScan, capture warRoomAICapture) []aianalysis.EvidenceItem {
	items, _ := srv.collectInvestigationEvidenceFor(ctx, cluster, scan, capture, investigationFocus{})
	return items
}

// collectInvestigationEvidenceFor honors an explicit container and run. A container
// the pod does not have, or a previous run that never existed, is an error the caller
// reports; it is never replaced by a different container or run.
func (srv *server) collectInvestigationEvidenceFor(ctx context.Context, cluster string, scan *clusterScan, capture warRoomAICapture, focus investigationFocus) ([]aianalysis.EvidenceItem, error) {
	var focusErr error
	items := srv.collectEvidence(ctx, cluster, scan, capture, focus, failureContextExcerpt, &focusErr)
	return items, focusErr
}

func (srv *server) collectEvidence(ctx context.Context, cluster string, scan *clusterScan, capture warRoomAICapture, focus investigationFocus, renderExcerpt func([]byte, logFailures) failureContext, focusErr *error) []aianalysis.EvidenceItem {
	if logSharingExcluded(focus.Container) {
		*focusErr = errFocusContainerExcluded
		return nil
	}
	issue := capture.Selection.Issue
	kind := store.CanonicalIssueType(issue.Type)
	if issue.IsNode || (!logSignalsSupportedIssueType(issue) && kind != store.IssuePodStartupBlocked) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client, err := srv.kubeClientFor(cluster, nil)
	if err != nil {
		return []aianalysis.EvidenceItem{investigationGap("Live pod", err)}
	}
	pod, err := client.CoreV1().Pods(issue.Namespace).Get(ctx, issue.Resource, metav1.GetOptions{})
	if err != nil {
		return []aianalysis.EvidenceItem{investigationGap("Live pod", err)}
	}
	replaced := issue.Attribution != nil && issue.Attribution.PodUID != pod.UID
	if scan != nil && scan.aiPodEvidence != nil {
		snapshot := scan.aiPodEvidence.pods[issue.Namespace+"/"+issue.Resource]
		replaced = replaced || snapshot.uid != "" && snapshot.uid != string(pod.UID)
	}
	if replaced {
		return []aianalysis.EvidenceItem{{Type: aianalysis.EvidenceObservation, Summary: "Live pod", Details: "source_unavailable=pod_replaced_since_scan"}}
	}
	items, events := investigationEvents(ctx, client, pod.Namespace, "Pod", pod.Name, string(pod.UID), 4)
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodScheduled && condition.Status == corev1.ConditionFalse {
			items = append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Pod scheduling", Details: "scheduled=false; reason=" + warRoomAIReason(condition.Reason)})
			break
		}
	}
	items = append(items, investigationVolumeEvidence(ctx, client, pod)...)
	target, status := investigationTarget(pod, issue)
	if focus.Container != "" {
		var found bool
		if target, status, found = focusedLogTarget(pod, focus.Container); !found {
			*focusErr = errFocusContainerUnknown
			return nil
		}
	}
	if target == nil {
		if !srv.permitsLogExcerpts() {
			return items
		}
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: "source_unavailable=no_unambiguous_container"})
	}
	config := targetConfiguration(target, pod)
	if owner := metav1.GetControllerOf(pod); owner != nil && !strings.ContainsAny(owner.Kind+owner.Name, ";=\r\n") {
		config += "; pod_controller=" + owner.Kind + "/" + owner.Name
	}
	for _, init := range pod.Spec.InitContainers {
		if init.Name == target.Name {
			config += "; role=init"
			if status != nil && status.State.Terminated != nil {
				config += fmt.Sprintf("; exit_code=%d", status.State.Terminated.ExitCode)
			}
			break
		}
	}
	items = append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceConfiguration, Summary: "Target container configuration", Details: config})
	if !srv.permitsLogExcerpts() {
		return items
	}
	// A native sidecar that blocks startup can be the automatic target.
	if logSharingExcluded(target.Name) {
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: "container=" + target.Name + "; source_unavailable=container_excluded", ContainerOutput: true})
	}
	if status == nil {
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: "source_unavailable=container_status_not_observed", ContainerOutput: true})
	}
	source := "current"
	switch {
	case focus.Run == "previous":
		if status.RestartCount == 0 {
			*focusErr = errFocusRunUnavailable
			return nil
		}
		source = "previous"
	case focus.Run == "current" && status.State.Waiting != nil && status.RestartCount > 0:
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: "container=" + target.Name + "; run=current; source_unavailable=current_run_not_running; waiting_reason=" + warRoomAIReason(status.State.Waiting.Reason), ContainerOutput: true})
	case focus.Run == "current" && status.State.Waiting == nil:
		// The container's current run, as asked.
	case status.State.Waiting != nil && status.RestartCount == 0:
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: "source_unavailable=no_observed_container_run; waiting_reason=" + warRoomAIReason(status.State.Waiting.Reason), ContainerOutput: true})
	case status.State.Terminated != nil:
		// Default Kubernetes logs refer to this completed run.
	case status.RestartCount > 0 && (status.State.Waiting != nil || kind == store.IssueCrashLoop || kind == store.IssueOOMKilled || kind == store.IssueHighRestartCount):
		source = "previous"
	case status.State.Running == nil:
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: "source_unavailable=run_unknown", ContainerOutput: true})
	}
	identity := fmt.Sprintf("container=%s; run=%s; observed_restart_count=%d", target.Name, source, status.RestartCount)
	if !srv.permitsLocalLogReads() {
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: identity + "; source_unavailable=log_reads_disabled", ContainerOutput: true})
	}
	// The reads and their examination cost as much as a local analysis does.
	if !srv.localAnalyses.acquire() {
		*focusErr = errAnalysesBusy
		return nil
	}
	defer srv.localAnalyses.release()
	read, err := srv.readEvidenceLog(ctx, client, pod, status, source == "previous")
	if err != nil {
		gap := investigationGap("Container log availability", err)
		gap.Details = identity + "; " + gap.Details
		gap.ContainerOutput = true
		return append(items, gap)
	}
	data, _ := read.joined()
	if len(data) == 0 {
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: identity + "; observed=empty_log_stream", ContainerOutput: true})
	}
	known, err := locateFailures(ctx, kubernetesEvidence{pod: pod, events: events}, read, focus != investigationFocus{})
	if err != nil {
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: identity + "; source_unavailable=" + unavailableReason(err), ContainerOutput: true})
	}
	excerpt := renderExcerpt(data, known)
	if excerpt.Text == "" {
		return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: identity + "; observed=" + excerpt.absence(), ContainerOutput: true})
	}
	if excerpt.OutcomeOnly {
		identity += "; observed=exit_status_only"
	}
	if excerpt.Earlier {
		identity += "; log_position=before_unexamined_records" // not shown to have lasted
	}
	return append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceLogExcerpt, Summary: "Selected sanitized container log excerpt", Details: identity + "\n" + excerpt.Text, ContainerOutput: true})
}

func investigationGap(summary string, err error) aianalysis.EvidenceItem {
	return aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: summary, Details: "source_unavailable=" + unavailableReason(err)}
}

// unavailableReason names why a Kubernetes read failed.
func unavailableReason(err error) string {
	switch {
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
		return "access_denied"
	case apierrors.IsNotFound(err):
		return "not_found"
	case errors.Is(err, context.DeadlineExceeded), apierrors.IsTimeout(err):
		return "timed_out"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, errRunChanged):
		return "run_changed_during_read"
	case errors.Is(err, errRunUnconfirmed):
		return "run_not_confirmed"
	}
	if unavailable, _ := kubeletLogUnavailable(err, ""); unavailable {
		return "log_not_retained"
	}
	return "read_failed"
}

// blockingInitContainer returns the first init container that has not completed
// successfully, with its own status (nil if it has none yet). Restartable
// sidecar init containers that are running do not block.
func blockingInitContainer(pod *corev1.Pod) (*corev1.Container, *corev1.ContainerStatus) {
	for i := range pod.Spec.InitContainers {
		c := &pod.Spec.InitContainers[i]
		var s *corev1.ContainerStatus
		for j := range pod.Status.InitContainerStatuses {
			if pod.Status.InitContainerStatuses[j].Name == c.Name {
				s = &pod.Status.InitContainerStatuses[j]
				break
			}
		}
		if s == nil {
			return c, nil
		}
		if s.State.Terminated != nil && s.State.Terminated.ExitCode == 0 {
			continue
		}
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways && s.Started != nil && *s.Started {
			continue
		}
		return c, s
	}
	return nil, nil
}

func investigationTarget(pod *corev1.Pod, issue warRoomIssue) (*corev1.Container, *corev1.ContainerStatus) {
	// Sequential init blocks outrank app-container PodInitializing placeholders.
	if c, s := blockingInitContainer(pod); c != nil {
		return c, s
	}
	name := issue.Container
	if name == "" && len(pod.Spec.Containers) == 1 {
		name = pod.Spec.Containers[0].Name
	}
	if name == "" {
		evidence, known, _ := warRoomAITargetContainer(string(pod.UID), buildWarRoomAIContainerEvidence(pod), issue)
		if known {
			name = evidence.name
		}
	}
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if c.Name != name || logSharingExcluded(c.Name) {
			continue
		}
		for j := range pod.Status.ContainerStatuses {
			if pod.Status.ContainerStatuses[j].Name == name {
				return c, &pod.Status.ContainerStatuses[j]
			}
		}
		return c, nil
	}
	return nil, nil
}

var staticProbePath = regexp.MustCompile(`^/(?:[a-zA-Z][\w.-]{0,63}/?){0,6}$`)

func targetConfiguration(c *corev1.Container, pod *corev1.Pod) string {
	parts := []string{"container=" + c.Name}
	for _, p := range []struct {
		name  string
		probe *corev1.Probe
	}{{"readiness", c.ReadinessProbe}, {"liveness", c.LivenessProbe}, {"startup", c.StartupProbe}} {
		if p.probe == nil {
			continue
		}
		parts = append(parts, p.name+"_probe="+warRoomAIProbeType(p.probe))
		if h := p.probe.HTTPGet; h != nil {
			path := strings.SplitN(h.Path, "?", 2)[0]
			if staticProbePath.MatchString(path) {
				parts = append(parts, p.name+"_path="+path)
			}
			parts = append(parts, p.name+"_port="+h.Port.String())
		}
	}
	// Include only configuration source names; never sample their data, env values,
	// CLI arguments, command bodies, annotations, probe headers or secret keys.
	refs := map[string]bool{}
	for _, mount := range c.VolumeMounts {
		for _, v := range pod.Spec.Volumes {
			if v.Name == mount.Name && v.ConfigMap != nil {
				refs["config_map_ref="+v.ConfigMap.Name] = true
			}
		}
	}
	for _, env := range c.EnvFrom {
		if env.ConfigMapRef != nil {
			refs["config_map_ref="+env.ConfigMapRef.Name] = true
		}
		if env.SecretRef != nil {
			refs["secret_ref="+env.SecretRef.Name] = true
		}
	}
	for _, env := range c.Env {
		if e := env.ValueFrom; e != nil {
			if e.ConfigMapKeyRef != nil {
				refs["config_map_ref="+e.ConfigMapKeyRef.Name] = true
			}
			if e.SecretKeyRef != nil {
				refs["secret_ref="+e.SecretKeyRef.Name] = true
			}
		}
	}
	keys := make([]string, 0, len(refs))
	for k := range refs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(strings.Join(parts, "; "))+len(k) > 1000 {
			break
		}
		parts = append(parts, k)
	}
	return strings.Join(parts, "; ")
}

func investigationVolumeEvidence(ctx context.Context, client kubernetes.Interface, pod *corev1.Pod) []aianalysis.EvidenceItem {
	if pod.Status.Phase != corev1.PodPending {
		return nil
	}
	var items []aianalysis.EvidenceItem
	seen := map[string]bool{}
	for _, vol := range pod.Spec.Volumes {
		v := vol.PersistentVolumeClaim
		if v == nil || seen[v.ClaimName] {
			continue
		}
		if len(seen) == 2 {
			items = append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceObservation, Summary: "PVC inspection limit", Details: "additional_claims_not_inspected=true"})
			break
		}
		seen[v.ClaimName] = true
		pvc, err := client.CoreV1().PersistentVolumeClaims(pod.Namespace).Get(ctx, v.ClaimName, metav1.GetOptions{})
		summary := "Referenced persistent volume claim"
		if err != nil {
			item := investigationGap(summary, err)
			item.Details = "pod=" + pod.Name + "; claim=" + v.ClaimName + "; " + item.Details
			items = append(items, item)
			continue
		}
		details := "pod=" + pod.Name + "; claim=" + pvc.Name + "; phase=" + string(pvc.Status.Phase)
		if pvc.Spec.StorageClassName != nil {
			details += "; storage_class=" + *pvc.Spec.StorageClassName
		}
		items = append(items, aianalysis.EvidenceItem{Type: aianalysis.EvidenceConfiguration, Summary: summary, Details: details})
		if pvc.Status.Phase != corev1.ClaimBound {
			events, _ := investigationEvents(ctx, client, pod.Namespace, "PersistentVolumeClaim", pvc.Name, string(pvc.UID), 1)
			items = append(items, events...)
		}
	}
	return items
}

var probeHTTPStatus = regexp.MustCompile(`(?i)\b(readiness|liveness|startup) probe failed: http probe failed with statuscode: ([1-5][0-9]{2})\b`)

func investigationEvents(ctx context.Context, client kubernetes.Interface, ns, kind, name, uid string, max int) ([]aianalysis.EvidenceItem, []corev1.Event) {
	selector := fields.Set{"involvedObject.kind": kind, "involvedObject.name": name}
	if uid != "" {
		selector["involvedObject.uid"] = uid
	}
	list, err := client.CoreV1().Events(ns).List(ctx, metav1.ListOptions{FieldSelector: selector.AsSelector().String(), Limit: 100})
	if err != nil {
		return []aianalysis.EvidenceItem{investigationGap(kind+" events", err)}, nil
	}
	sort.SliceStable(list.Items, func(i, j int) bool {
		a, _ := warRoomAIEventObservedAt(&list.Items[i])
		b, _ := warRoomAIEventObservedAt(&list.Items[j])
		return a.After(b)
	})
	var items []aianalysis.EvidenceItem
	for _, ev := range list.Items {
		ref := ev.InvolvedObject
		if (ref.Namespace != "" && ref.Namespace != ns) || ref.Name != name || ref.Kind != kind || (uid != "" && string(ref.UID) != uid) {
			continue
		}
		if ev.Type != corev1.EventTypeWarning && ev.Reason != "Killing" {
			continue
		}
		details := "reason=" + warRoomAIReason(ev.Reason)
		if at, known := warRoomAIEventObservedAt(&ev); known {
			details += "; observed_at=" + at.UTC().Format(time.RFC3339)
		}
		if m := probeHTTPStatus.FindStringSubmatch(ev.Message); len(m) > 0 {
			details += "; probe=" + strings.ToLower(m[1]) + "; probe_http_status=" + m[2]
		}
		lower := strings.ToLower(ev.Message)
		for _, p := range []string{"liveness", "startup"} {
			if ev.Reason == "Killing" && strings.Contains(lower, "failed "+p+" probe") {
				details += "; kubelet_restart_trigger=" + p + "_probe_failure"
			}
		}
		if strings.Contains(lower, "unbound immediate persistentvolumeclaims") {
			details += "; scheduler_blocker=unbound_pvc"
		}
		items = append(items, aianalysis.EvidenceItem{
			Type: aianalysis.EvidenceEvent, Summary: kind + " event",
			Details:     details + "; count=" + warRoomAIEventCount(&ev),
			PodEventKey: podEventKey(&ev, uid), EventContainer: namedContainer(&ev),
		})
		if len(items) == max {
			break
		}
	}
	return items, list.Items
}
