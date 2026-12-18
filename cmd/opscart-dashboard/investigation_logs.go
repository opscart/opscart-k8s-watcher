package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	investigationLogTailLines int64 = 200
	investigationLogMaxBytes  int64 = 256 * 1024
)

type kubeClientFactory func(string, *apiCounters) (kubernetes.Interface, error)

type podLogReaderFunc func(context.Context, kubernetes.Interface, string, string, *corev1.PodLogOptions) ([]byte, error)

type investigationLogContainer struct {
	Name              string
	Init              bool
	Restarts          int32
	PreviousAvailable bool
	Selected          bool
}

// podLogContainers lists every container whose log can be read, init containers
// first, each with the restart count from its own status list. The Evidence page
// dropdown and the log endpoints both use it so they cannot disagree about which
// containers exist or whether previous logs do.
func podLogContainers(pod *corev1.Pod) []investigationLogContainer {
	restarts := func(statuses []corev1.ContainerStatus, name string) int32 {
		for _, status := range statuses {
			if status.Name == name {
				return status.RestartCount
			}
		}
		return 0
	}
	var out []investigationLogContainer
	for _, c := range pod.Spec.InitContainers {
		n := restarts(pod.Status.InitContainerStatuses, c.Name)
		out = append(out, investigationLogContainer{Name: c.Name, Init: true, Restarts: n, PreviousAvailable: n > 0})
	}
	for _, c := range pod.Spec.Containers {
		n := restarts(pod.Status.ContainerStatuses, c.Name)
		out = append(out, investigationLogContainer{Name: c.Name, Restarts: n, PreviousAvailable: n > 0})
	}
	return out
}

func logPreviewEnabledFromEnv() bool {
	raw := strings.TrimSpace(os.Getenv("OPSCART_LOGS_ENABLED"))
	if raw == "" {
		return true
	}
	enabled, err := strconv.ParseBool(raw)
	if err != nil {
		log.Printf("logs: invalid OPSCART_LOGS_ENABLED value %q; log preview disabled", raw)
		return false
	}
	return enabled
}

func readPodLogs(ctx context.Context, clientset kubernetes.Interface, namespace, podName string, options *corev1.PodLogOptions) ([]byte, error) {
	return podLogRequest(clientset, namespace, podName, options).DoRaw(ctx)
}

// podLogRequest is the pod log request shared by the log viewer and the
// readiness reader. Each caller chooses its own options and limits.
func podLogRequest(clientset kubernetes.Interface, namespace, podName string, options *corev1.PodLogOptions) *rest.Request {
	return clientset.CoreV1().Pods(namespace).GetLogs(podName, options)
}

func (srv *server) configuredCluster(ctx string) bool {
	for _, configured := range srv.clusterList {
		if configured == ctx {
			return true
		}
	}
	return false
}

func isActiveInvestigationTarget(scan *clusterScan, namespace, podName, issueType string) bool {
	_, ok := activeInvestigationIssue(scan, namespace, podName, issueType)
	return ok
}

// activeInvestigationIssue is the latest scan's finding for this pod and
// issue type, as the War Room lists it (including its severity rules).
func activeInvestigationIssue(scan *clusterScan, namespace, podName, issueType string) (warRoomIssue, bool) {
	if scan == nil {
		return warRoomIssue{}, false
	}
	for _, issue := range collectWarRoomIssues(scan, 0) {
		issuePod := strings.SplitN(issue.Resource, "/", 2)[0]
		if issue.Namespace == namespace && issuePod == podName && issue.Type == issueType {
			return issue, true
		}
	}
	return warRoomIssue{}, false
}

func validInvestigationLogType(issueType string) bool {
	switch issueType {
	case "crash_loop", "image_pull_backoff", "oomkilled", "privileged_container", "probe_failure", store.IssuePodStartupBlocked:
		return true
	default:
		return false
	}
}

func writeInvestigationLogError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// investigationLogRead is one bounded read of a container's log, already
// validated against the active investigation target.
type investigationLogRead struct {
	pod, container, source string
	data                   []byte
}

// readInvestigationLogs validates a log request and performs the single bounded
// read shared by the log preview and the failure-block preview: the same cluster,
// pod, container and current/previous selection, access setting and read limits.
// On failure it has already written the error response.
func (srv *server) readInvestigationLogs(w http.ResponseWriter, r *http.Request) (investigationLogRead, bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeInvestigationLogError(w, http.StatusMethodNotAllowed, "method not allowed")
		return investigationLogRead{}, false
	}
	if !srv.logsEnabled {
		writeInvestigationLogError(w, http.StatusNotFound, "container log preview is disabled")
		return investigationLogRead{}, false
	}

	ctxName := srv.activeCtx(r)
	namespace := r.URL.Query().Get("ns")
	podName := r.URL.Query().Get("pod")
	containerName := r.URL.Query().Get("container")
	issueType := r.URL.Query().Get("type")
	previousValue := r.URL.Query().Get("previous")
	previous := previousValue == "true"

	if !srv.configuredCluster(ctxName) {
		writeInvestigationLogError(w, http.StatusBadRequest, "invalid cluster")
		return investigationLogRead{}, false
	}
	if len(validation.IsDNS1123Label(namespace)) > 0 ||
		len(validation.IsDNS1123Subdomain(podName)) > 0 ||
		len(validation.IsDNS1123Label(containerName)) > 0 ||
		(previousValue != "" && previousValue != "true" && previousValue != "false") ||
		!validInvestigationLogType(issueType) {
		writeInvestigationLogError(w, http.StatusBadRequest, "invalid log request")
		return investigationLogRead{}, false
	}

	state := srv.getState(ctxName)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	if !isActiveInvestigationTarget(scan, namespace, podName, issueType) {
		writeInvestigationLogError(w, http.StatusNotFound, "active investigation target not found")
		return investigationLogRead{}, false
	}

	clientset, err := srv.kubeClientFor(ctxName, nil)
	if err != nil {
		log.Printf("investigation logs: kube client: %v", err)
		writeInvestigationLogError(w, http.StatusBadGateway, "cluster connection failed: "+strings.ToLower(liveClientFailureLabel(err)))
		return investigationLogRead{}, false
	}
	requestCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	pod, err := clientset.CoreV1().Pods(namespace).Get(requestCtx, podName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			writeInvestigationLogError(w, http.StatusNotFound, "pod not found")
			return investigationLogRead{}, false
		}
		if requestCtx.Err() == context.DeadlineExceeded {
			writeInvestigationLogError(w, http.StatusGatewayTimeout, "pod lookup timed out")
			return investigationLogRead{}, false
		}
		log.Printf("investigation logs: getting pod %s/%s: %v", namespace, podName, err)
		writeInvestigationLogError(w, http.StatusBadGateway, "pod lookup failed: "+strings.ToLower(liveFailureLabel(err)))
		return investigationLogRead{}, false
	}

	var target *investigationLogContainer
	for _, candidate := range podLogContainers(pod) {
		if candidate.Name == containerName {
			c := candidate
			target = &c
			break
		}
	}
	if target == nil {
		writeInvestigationLogError(w, http.StatusNotFound, "container not found")
		return investigationLogRead{}, false
	}
	if previous && !target.PreviousAvailable {
		writeInvestigationLogError(w, http.StatusConflict, "previous logs are unavailable for this container")
		return investigationLogRead{}, false
	}

	options := &corev1.PodLogOptions{
		Container:  containerName,
		Previous:   previous,
		TailLines:  int64Pointer(investigationLogTailLines),
		LimitBytes: int64Pointer(investigationLogMaxBytes),
		Timestamps: true,
	}
	logBytes, err := srv.podLogReader(requestCtx, clientset, namespace, podName, options)
	if err != nil {
		if requestCtx.Err() == context.DeadlineExceeded {
			writeInvestigationLogError(w, http.StatusGatewayTimeout, "log request timed out")
			return investigationLogRead{}, false
		}
		log.Printf("investigation logs: reading %s/%s container %s: %v", namespace, podName, containerName, err)
		writeInvestigationLogError(w, http.StatusBadGateway, "logs could not be read: "+strings.ToLower(liveFailureLabel(err)))
		return investigationLogRead{}, false
	}

	source := "current"
	if previous {
		source = "previous"
	}
	return investigationLogRead{pod: podName, container: containerName, source: source, data: logBytes}, true
}

// handleInvestigationLogs returns a bounded live preview for one container
// belonging to the active issue being investigated. Log bodies are returned
// directly to the browser and are never sent to the incident store.
func (srv *server) handleInvestigationLogs(w http.ResponseWriter, r *http.Request) {
	read, ok := srv.readInvestigationLogs(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"pod":        read.pod,
		"container":  read.container,
		"source":     read.source,
		"tail_lines": investigationLogTailLines,
		"logs":       string(read.data),
	})
}

func populateInvestigationLogContainers(data *investigationPageData, pod *corev1.Pod) {
	containers := podLogContainers(pod)
	selectedName := data.ContainerName
	selectedExists := false
	for _, container := range containers {
		if container.Name == selectedName {
			selectedExists = true
			break
		}
	}
	if !selectedExists && len(containers) > 0 {
		// An init container that has not completed is why the app cannot start, so
		// it is the default; otherwise the first application container, as before.
		if blocking, _ := blockingInitContainer(pod); blocking != nil {
			selectedName = blocking.Name
		} else if len(pod.Spec.Containers) > 0 {
			selectedName = pod.Spec.Containers[0].Name
		} else {
			selectedName = containers[0].Name
		}
	}
	data.ContainerName = selectedName
	data.DefaultLogSource = "current"
	for i := range containers {
		containers[i].Selected = containers[i].Name == selectedName
		if containers[i].Selected && containers[i].Restarts > 0 {
			data.DefaultLogSource = "previous"
		}
	}
	data.LogContainers = containers
}

func int64Pointer(value int64) *int64 {
	return &value
}
