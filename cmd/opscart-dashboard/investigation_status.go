package main

import (
	"fmt"
	"strconv"
	"strings"
)

// statusFact is one short fact of the header's status strip.
type statusFact struct {
	Value string // "0/1 ready"
	Tone  string // bad, warn or good; empty for a neutral fact
	About string // what the fact describes, for the tooltip and screen readers
}

func countWord(n int32, word string) string {
	if n != 1 {
		word += "s"
	}
	return countLabel(n) + " " + word
}

func restartFact(n int32, about string) statusFact {
	f := statusFact{Value: countWord(n, "restart"), About: about}
	if n > 0 {
		f.Tone = "warn"
	}
	return f
}

func exitFact(label, code, about string) statusFact {
	f := statusFact{Value: label + " " + code, About: about}
	if code != "0" {
		f.Tone = "bad"
	}
	return f
}

// StatusFacts are the strip of a live workload page: replica readiness of a
// replicated owner, then the focus container's restarts, exit code and
// readiness. A value Kubernetes does not report is left out or named as not
// reported, never shown as zero.
func (d investigationPageData) StatusFacts() []statusFact {
	if !d.LiveWorkload() || d.PodName == "" {
		return nil
	}
	var facts []statusFact
	switch d.OwnerKind {
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
		if d.BlastTotal > 0 {
			f := statusFact{Value: fmt.Sprintf("%d/%d ready", d.BlastHealthy, d.BlastTotal), Tone: "good",
				About: "Pods Kubernetes currently reports for " + d.OwnerKind + " " + d.OwnerName}
			if d.BlastHealthy == 0 {
				f.Tone = "bad"
			} else if d.BlastHealthy < d.BlastTotal {
				f.Tone = "warn"
			}
			facts = append(facts, f)
		}
	}
	o := d.Observation
	if o == nil || !o.StatusReported {
		return append(facts, statusFact{Value: "Container status not reported", Tone: "warn"})
	}
	facts = append(facts, restartFact(o.Restarts, "Restarts of container "+o.Container))
	switch {
	case o.State == "Terminated":
		facts = append(facts, exitFact("Exit code", o.TerminatedExit, "Current run of container "+o.Container))
	case o.LastExit != "" && o.State == "Running":
		facts = append(facts, exitFact("Last exit code", o.LastExit, "Previous run of container "+o.Container+"; the current run is running"))
	case o.LastExit != "":
		facts = append(facts, exitFact("Exit code", o.LastExit, "Previous run of container "+o.Container))
	}
	ready := statusFact{Value: o.ReadyLabel(), Tone: "warn", About: "Readiness of container " + o.Container}
	if o.Ready == "Yes" {
		ready.Tone = "good"
	}
	return append(facts, ready)
}

// scanStatusFacts are the strip of the AI Analysis tab, which never reads
// Kubernetes: the target container as the latest scan recorded it.
func scanStatusFacts(scan *clusterScan, issue warRoomIssue) []statusFact {
	if issue.IsNode || isNamespaceFinding(issue) || scan == nil || scan.aiPodEvidence == nil {
		return nil
	}
	pod, ok := scan.aiPodEvidence.pods[issue.Namespace+"/"+issue.Resource]
	if !ok {
		return nil
	}
	c, known, _ := warRoomAITargetContainer(pod.uid, pod.containers, issue)
	if !known {
		return nil
	}
	const scanned = ", from the latest scan"
	var facts []statusFact
	if n, err := strconv.Atoi(c.restartCount); err == nil {
		facts = append(facts, restartFact(int32(n), "Restarts of container "+c.name+scanned))
	}
	if c.currentExitCode != "" {
		facts = append(facts, exitFact("Exit code", c.currentExitCode, "Latest run of container "+c.name+scanned))
	} else if _, err := strconv.Atoi(c.lastTerminationExitCode); err == nil {
		facts = append(facts, exitFact("Last exit code", c.lastTerminationExitCode, "Last termination of container "+c.name+scanned))
	}
	switch c.ready {
	case "true":
		facts = append(facts, statusFact{Value: "Ready", Tone: "good", About: "Readiness of container " + c.name + scanned})
	case "false":
		facts = append(facts, statusFact{Value: "Not ready", Tone: "warn", About: "Readiness of container " + c.name + scanned})
	}
	return facts
}

// PodDetailsHref links the AI Analysis tab's strip to the live pod details
// on the Evidence tab, the only page that reads them.
func (d investigationAIPageData) PodDetailsHref() string {
	if d.EvidenceTabHref == "" {
		return ""
	}
	return d.EvidenceTabHref + "#inv-observe-title"
}

// ProbeEvidence is the failure evidence when it is about a probe, which the
// page shows with the configured probes; StateEvidence is any other, which it
// shows with the pod details.
func (d investigationPageData) ProbeEvidence() *failureEvidence {
	if e := d.FailureEvidence; e != nil && e.Title == probeEvidenceTitle {
		return e
	}
	return nil
}

func (d investigationPageData) StateEvidence() *failureEvidence {
	if d.ProbeEvidence() != nil {
		return nil
	}
	return d.FailureEvidence
}

// visibleEvents is how many of the most recent events the Evidence page
// lists before the operator asks for all of them.
const visibleEvents = 4

// listedEvent is one row of the event list. Later rows wait for the operator
// to ask for every event.
type listedEvent struct {
	investigationEvent
	Later bool
}

// EventList is every event, most recent first. When none of the first
// visibleEvents is a warning, the most recent older warning is listed too,
// so routine events never hide that there was one.
func (d investigationPageData) EventList() []listedEvent {
	rows := make([]listedEvent, len(d.Events))
	warned := false
	for i, e := range d.Events {
		rows[i] = listedEvent{investigationEvent: e, Later: i >= visibleEvents}
		if e.Type == "Warning" && !warned {
			rows[i].Later, warned = false, true
		}
	}
	return rows
}

// LaterEvents and LaterWarnings count the events the list holds back.
func (d investigationPageData) LaterEvents() int {
	return d.countLater(func(listedEvent) bool { return true })
}

func (d investigationPageData) LaterWarnings() int {
	return d.countLater(func(e listedEvent) bool { return e.Type == "Warning" })
}

func (d investigationPageData) countLater(match func(listedEvent) bool) int {
	n := 0
	for _, e := range d.EventList() {
		if e.Later && match(e) {
			n++
		}
	}
	return n
}

// BlastUnavailable reports that the namespace's pods could not be read, so
// an empty blast radius is unknown rather than empty.
func (d investigationPageData) BlastUnavailable() bool {
	for _, part := range d.PartialUnavailable {
		if strings.HasPrefix(part, "Blast radius (") {
			return true
		}
	}
	return false
}
