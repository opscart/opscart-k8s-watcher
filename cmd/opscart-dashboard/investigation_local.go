package main

import (
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Local diagnosis of container logs that a caller has already read under
// permitsLocalLogReads. It reads no cluster, setting or provider, consults
// neither the AI settings nor the log transmission policy, and keeps no log
// bytes: only the structured observations logsignal derives. Nothing in the
// dashboard calls it automatically; scans, page rendering and background work
// never fetch logs for it.

// localLogRead is one bounded read of one container run. containerID is the
// run's container ID as the pod status reported it, when the caller confirmed
// the read served that run; it is never derived from the log content.
type localLogRead struct {
	container   string
	containerID string
	recency     investigation.Recency
	data        []byte
	truncated   bool // the read stopped at its byte limit
	collectedAt time.Time
	// segments and coverage replace data and truncated for a read collected
	// by collectRunLog.
	segments []logSegment
	coverage *logCoverage
	// outcome is what the read yielded for the unified local investigation
	// (diagnoseCombined); diagnoseLocalLogs reads data only.
	outcome investigation.ReadOutcome
}

// localLogDiagnosis is the Case built from the reads, what each read yielded,
// and the matching rule's Result. Rule is empty when no rule matched: that is
// no diagnosis, not an insufficient-evidence one.
type localLogDiagnosis struct {
	Case     investigation.Case
	Readings []logsignal.Reading // one per read, in read order
	Rule     string
	Result   investigation.Result
}

// localRules run in the order the provider review uses (route, volume,
// token); the first that matches decides.
var localRules = []struct {
	name     string
	diagnose func(investigation.Case) (investigation.Result, bool, error)
}{
	{"route", investigation.DiagnoseRoute},
	{"volume", investigation.DiagnoseVolume},
	{"token", investigation.DiagnoseToken},
}

// diagnoseLocalLogs builds the Case for subject (cluster, namespace and
// workload) from pod's identity and the reads, in the order given: pass a
// container's previous run before its current run so the latest failure is
// also the latest in collection order. A read container that pod runs as an
// init container is recorded from the pod specification.
func diagnoseLocalLogs(subject investigation.Target, pod *corev1.Pod, reads []localLogRead, now time.Time) (localLogDiagnosis, error) {
	d := localLogDiagnosis{Case: investigation.Case{ID: "local-logs", Target: subject, CapturedAt: now, AssessedAt: now}}
	inits := map[string]bool{}
	for _, c := range pod.Spec.InitContainers {
		inits[c.Name] = true
	}
	recorded := map[string]bool{}
	for i, read := range reads {
		t := subject
		t.PodName, t.PodUID, t.Container, t.Recency = pod.Name, string(pod.UID), read.container, read.recency
		t.Run = investigation.Run{ContainerID: read.containerID}
		if inits[read.container] && !recorded[read.container] {
			recorded[read.container] = true
			role := t
			role.Recency, role.Run = investigation.RecencyUnknown, investigation.Run{}
			d.Case.Evidence = append(d.Case.Evidence, investigation.Observation{
				ID: "pod-spec." + strconv.Itoa(len(recorded)), Code: investigation.CodeInitContainer,
				Source: investigation.SourceConfig, Strength: investigation.StrengthObserved,
				CollectedAt: read.collectedAt, Target: role, Support: []string{"pod-spec"}})
		}
		reading := logsignal.Observe(read.data, logsignal.Read{Target: t,
			Evidence: "log" + strconv.Itoa(i+1), CollectedAt: read.collectedAt, Truncated: read.truncated})
		d.Readings = append(d.Readings, reading)
		d.Case.Evidence = append(d.Case.Evidence, reading.Observations...)
	}
	for _, rule := range localRules {
		result, matched, err := rule.diagnose(d.Case)
		if err != nil {
			return d, err
		}
		if matched {
			d.Rule, d.Result = rule.name, result
			return d, nil
		}
	}
	return d, nil
}
