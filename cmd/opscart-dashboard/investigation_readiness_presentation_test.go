package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// No identifier, untrusted sentinel or log text survives the presentation,
// and the executor emits no diagnostics of its own. The sentinel enters as an
// adapter-assigned finding ID and as pod fields the projection never keeps;
// the fake classifier's raw line holds it too, and only a structured signal
// crosses the boundary.
func TestReadinessPresentationAllowlist(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	scenarios := map[string]func(*execHarness) readinessRequest{
		"collected": func(h *execHarness) readinessRequest {
			sidecar := token401()
			sidecar.id, sidecar.container, sidecar.containerID = rSentinel, "proxy", "containerd://cid-proxy-1"
			h.reader.log = linesWith(fakeClassify("2026-12-01T10:00:35Z auth failed status=401 token=" + rSentinel)...)
			return readinessRequestFixture(sidecar)
		},
		"discarded": func(h *execHarness) readinessRequest {
			h.reader.log = linesWith(signal401(35))
			h.reader.pods = append(h.reader.pods, liveWith(func(p *corev1.Pod) { p.UID = "uid-pod-2" }))
			return readinessRequestFixture()
		},
		"advice": func(h *execHarness) readinessRequest { return readinessRequestFixture(token401()) },
	}
	forbidden := []string{rSentinel, rUID, "uid-pod-2", "cid-app", "cid-proxy", rPod, rNamespace,
		rCluster, rFingerprint, readinessIDPrefix, logFindingIDPrefix, execReadID, readinessPodID, "token-1"}
	for name, setup := range scenarios {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		run := h.run(setup(h))
		p := run.presentation()
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{string(data), fmt.Sprintf("%+v", p)} {
			for _, f := range forbidden {
				if strings.Contains(text, f) {
					t.Fatalf("%s: presentation leaks %q", name, f)
				}
			}
		}
		if internal, _ := json.Marshal(run); string(internal) != "{}" {
			t.Fatalf("%s: internal run serializes as %s", name, internal)
		}
		if p.Stop == "" || p.PlannerStop == "" || len(p.Observations) == 0 {
			t.Fatalf("%s: presentation empty: %s", name, data)
		}
	}
	if logs.Len() != 0 {
		t.Fatalf("executor emitted diagnostics: %q", logs.String())
	}
}

func TestReadinessPresentationFields(t *testing.T) {
	h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
	h.reader.log = linesWith(signal401(35))
	p := h.run(readinessRequestFixture()).presentation()
	if p.Stop != string(stopCollected) || p.Read != string(collectLines) || !p.Reassessed ||
		p.NextCheck != "check_identity_provider_diagnostic" || p.Discarded ||
		p.Usage != (readinessUsage{Steps: 3, Requests: 3, LogBytes: 4096}) {
		t.Fatalf("presentation %+v", p)
	}
	if !p.ObservedAt.Equal(rat(45)) || !p.AttemptedAt.Equal(rat(61)) || !p.CollectedAt.Equal(rat(62)) {
		t.Fatal("timestamps merged or lost")
	}
	var near *presentedObservation
	for i := range p.Observations {
		if p.Observations[i].Code == "failures_within_window" {
			near = &p.Observations[i]
		}
	}
	if near == nil || near.Interval != 5 || near.Strength != "correlated" {
		t.Fatalf("observations %+v", p.Observations)
	}

	h = newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
	h.approved = false
	p = h.run(readinessRequestFixture()).presentation()
	if p.Stop != string(stopApprovalMissing) || p.NextCheck != "read_current_log" || p.Read != string(collectSkipped) ||
		p.AttemptedAt != nil || p.Usage.Requests != 0 {
		t.Fatalf("plan presentation %+v", p)
	}
}

// fakeClassify stands in for the classifier: it reads a raw line and returns
// only a structured signal.
func fakeClassify(raw string) []logSignal {
	if !strings.Contains(raw, "status=401") {
		return nil
	}
	return []logSignal{signal401(35)}
}
