package main

import (
	"context"
	"encoding/json"
	"errors"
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
	Name               string
	Init               bool
	Restarts           int32
	PreviousAvailable  bool
	Selected           bool
	LogSharingExcluded bool // its log is never AI evidence, only viewed locally
	// Runs are the executions Kubernetes can return now, previous first;
	// DefaultRun is the one that best investigates the latest failure, ""
	// when the container has no readable run.
	Runs       []containerRun
	DefaultRun string
}

// Run is the container's run named current or previous, if readable.
func (c investigationLogContainer) Run(name string) *containerRun {
	for i := range c.Runs {
		if c.Runs[i].Run == name {
			return &c.Runs[i]
		}
	}
	return nil
}

// podLogContainers lists every container whose log can be read, init containers
// first, each with the restart count and the readable runs from its own status
// entry. The Evidence page dropdown and the log endpoints both use it so they
// cannot disagree about which containers exist or which runs they have.
func podLogContainers(pod *corev1.Pod) []investigationLogContainer {
	entry := func(name string, init bool, statuses []corev1.ContainerStatus) investigationLogContainer {
		c := investigationLogContainer{Name: name, Init: init, LogSharingExcluded: logSharingExcluded(name)}
		if status := containerStatusNamed(statuses, name); status != nil {
			c.Restarts = status.RestartCount
			c.Runs, c.DefaultRun = containerRuns(string(pod.UID), status), preferredRun(status)
		}
		c.PreviousAvailable = c.Run("previous") != nil
		return c
	}
	var out []investigationLogContainer
	for _, c := range pod.Spec.InitContainers {
		out = append(out, entry(c.Name, true, pod.Status.InitContainerStatuses))
	}
	for _, c := range pod.Spec.Containers {
		out = append(out, entry(c.Name, false, pod.Status.ContainerStatuses))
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
	execution              string // the execution token the read was bound to, if any
	moved                  bool   // the selected current run is now the previous run
	data                   []byte
}

// readInvestigationLogs validates a log viewer request and performs its
// single bounded read: the cluster, pod, container and run selection, access
// setting and read limits, and that the read served the selected execution.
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
	execution := r.URL.Query().Get("execution") // optional: the execution the page listed for the run

	if !srv.configuredCluster(ctxName) {
		writeInvestigationLogError(w, http.StatusBadRequest, "invalid cluster")
		return investigationLogRead{}, false
	}
	if len(validation.IsDNS1123Label(namespace)) > 0 ||
		len(validation.IsDNS1123Subdomain(podName)) > 0 ||
		len(validation.IsDNS1123Label(containerName)) > 0 ||
		(previousValue != "" && previousValue != "true" && previousValue != "false") ||
		(execution != "" && !boundedToken(execution, 32)) || !validInvestigationLogType(issueType) {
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

	_, status, found := focusedLogTarget(pod, containerName)
	if !found {
		writeInvestigationLogError(w, http.StatusNotFound, "container not found")
		return investigationLogRead{}, false
	}
	runID, moved, status2, message := viewerRun(string(pod.UID), status, previous, execution)
	if status2 != 0 {
		writeInvestigationLogError(w, status2, message)
		return investigationLogRead{}, false
	}
	previous = previous || moved
	before := runIdentity(*status)

	options := &corev1.PodLogOptions{
		Container:  containerName,
		Previous:   previous,
		TailLines:  int64Pointer(investigationLogTailLines),
		LimitBytes: int64Pointer(investigationLogMaxBytes),
		Timestamps: true,
	}
	logBytes, err := srv.readContainerLog(requestCtx, clientset, namespace, podName, options)
	if err != nil {
		if requestCtx.Err() == context.DeadlineExceeded {
			writeInvestigationLogError(w, http.StatusGatewayTimeout, "log request timed out")
			return investigationLogRead{}, false
		}
		unavailable, attributed := kubeletLogUnavailable(err, runID)
		if unavailable && !attributed && !sameRun(requestCtx, clientset.CoreV1().Pods(namespace), pod, containerName, before) {
			writeInvestigationLogRunChanged(w) // the error is about another execution
			return investigationLogRead{}, false
		}
		if unavailable {
			// The kubelet's own error, never shown as a log line. Its text
			// names a runtime container ID, so it is not echoed.
			message := "Kubernetes could not return this run's log"
			if attributed {
				message = "Kubernetes no longer retains this run's log"
			}
			writeInvestigationLogUnavailable(w, message)
			return investigationLogRead{}, false
		}
		log.Printf("investigation logs: reading %s/%s container %s: %v", namespace, podName, containerName, err)
		writeInvestigationLogError(w, http.StatusBadGateway, "logs could not be read: "+strings.ToLower(liveFailureLabel(err)))
		return investigationLogRead{}, false
	}
	// The kubelet serves a read by name, current or previous, from the
	// status it holds at read time. A restart or a pod replacement between
	// the status read and the log read would serve another execution under
	// the requested name, so the log is returned only if a fresh read of
	// the pod still shows the same pod and run, as the local analysis checks.
	if !sameRun(requestCtx, clientset.CoreV1().Pods(namespace), pod, containerName, before) {
		writeInvestigationLogRunChanged(w)
		return investigationLogRead{}, false
	}

	source := "current"
	if previous {
		source = "previous"
	}
	return investigationLogRead{pod: podName, container: containerName, source: source, data: logBytes,
		execution: execution, moved: moved}, true
}

// viewerRun decides which run a log viewer read serves, or why none does
// (an HTTP status and a fixed message). With an execution, the read is bound
// to it: a current run that has since ended and been restarted is read as
// the previous run (moved), and an execution Kubernetes no longer lists is
// refused. Without one, a current read of a container waiting to restart is
// refused, because the kubelet would return the previous run in its place.
func viewerRun(podUID string, status *corev1.ContainerStatus, previous bool, execution string) (id string, moved bool, code int, message string) {
	if execution != "" {
		for _, run := range containerRuns(podUID, status) {
			if run.Token == execution && (run.Run == "previous" || !previous) {
				return run.ContainerID, run.Run == "previous" && !previous, 0, ""
			}
		}
		return "", false, http.StatusConflict, "the selected run is no longer the one Kubernetes reports; refresh the investigation"
	}
	id, err := selectedRun(status, previous)
	switch {
	case err == nil:
		return id, false, 0, ""
	case errors.Is(err, errLocalCurrentNotRunning):
		return "", false, http.StatusConflict, "the container is waiting to restart, so it has no current run; select the previous run"
	case previous:
		return "", false, http.StatusConflict, "previous logs are unavailable for this container"
	}
	return "", false, http.StatusConflict, "Kubernetes reports no run of this container with a log yet"
}

// writeInvestigationLogUnavailable answers a read Kubernetes could not serve
// for a reason it reported, so the viewer shows an unavailable state rather
// than a failed request.
func writeInvestigationLogUnavailable(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message, "reason": "log_unavailable"})
}

// writeInvestigationLogRunChanged answers a read whose run changed while its
// log was read: the log is discarded, not returned under the requested run.
func writeInvestigationLogRunChanged(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]string{"reason": "run_changed",
		"error": "the container restarted or the pod was replaced while its log was read, so nothing was loaded; refresh the investigation to choose a run"})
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
		"execution":  read.execution,
		"moved":      read.moved,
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
	data.DefaultLogSource = ""
	for i := range containers {
		containers[i].Selected = containers[i].Name == selectedName
		if containers[i].Selected {
			data.DefaultLogSource = containers[i].DefaultRun
		}
	}
	data.LogContainers = containers
}

func int64Pointer(value int64) *int64 {
	return &value
}
