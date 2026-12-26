package analyzer

import (
	"time"

	corev1 "k8s.io/api/core/v1"
)

// restartLoopWindow is how long a container must keep running before its
// restarts stop counting as one loop. The kubelet resets its restart backoff
// after the same time, so a container is out of the loop here when Kubernetes
// treats it so.
const restartLoopWindow = 10 * time.Minute

// inRestartLoop reports a running container that is between two failures of a
// restart loop. A loop shows as CrashLoopBackOff only while the kubelet
// waits; each new run looks healthy, and even Ready, until it ends too. The
// pod status alone decides, so nothing is stored: at least two restarts, and
// a last run that was short and ended recently. A run of unknown start or end
// decides nothing.
func inRestartLoop(cs corev1.ContainerStatus, now time.Time) bool {
	last := cs.LastTerminationState.Terminated
	if cs.State.Running == nil || cs.RestartCount < 2 || last == nil || last.StartedAt.IsZero() || last.FinishedAt.IsZero() {
		return false
	}
	return last.FinishedAt.Sub(last.StartedAt.Time) < restartLoopWindow && now.Sub(last.FinishedAt.Time) < restartLoopWindow
}
