package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	certError   = "ERROR c.e.app.SigningConfig - Failed to load signing certificate: /certs/tls.crt not found"
	brokerError = "ERROR Failed to connect to broker queue-0:9092: connection refused"
)

// gappedLog is a log whose middle no evidence read returns.
func gappedLog(first, last []string) []string {
	return slices.Concat([]string{"INFO signer starting"}, first, labRepeat(20000, "INFO GET /healthz 200 2ms"), last)
}

func evidenceLogHarness(t *testing.T, state labState, log []string) (*evidenceHarness, *corev1.Pod) {
	t.Helper()
	h, pod, _ := newLabHarness(t, labScenario{log: log, state: state, reason: "Error", exit: 137}, false)
	return h, pod
}

// Evidence is taken from the reads a local analysis makes, within their
// bounds, and claims nothing about records that were not read.
func TestEvidenceReadsTheStartOfALongLog(t *testing.T) {
	for _, tc := range []struct {
		name          string
		state         labState
		log           []string
		reads         int
		want, without []string
	}{
		{"short log", labUnready, []string{"INFO signer starting", certError}, 1, []string{"/certs/tls.crt not found"}, []string{"log_position"}},
		{"early error of a running container", labUnready, gappedLog([]string{certError}, nil), 2,
			[]string{"run=current", "log_position=before_unexamined_records", "/certs/tls.crt not found"}, []string{"healthz"}},
		{"early error of the previous run", labBackoff, gappedLog([]string{certError}, nil), 2,
			[]string{"run=previous", "log_position=before_unexamined_records", "/certs/tls.crt not found"}, nil},
		{"recovery at once", labUnready, gappedLog([]string{brokerError, "INFO Reconnected to broker queue-0:9092 successfully"}, nil), 2,
			[]string{"observed=failures_followed_by_success_or_handled"}, []string{"connection refused"}},
		{"recovery after the records that were not read", labUnready, gappedLog([]string{brokerError}, []string{"INFO Reconnected to broker queue-0:9092 successfully"}), 2,
			[]string{"observed="}, []string{"connection refused"}},
		{"early and final failure", labBackoff, gappedLog([]string{brokerError}, []string{"FATAL Unable to open ledger file /data/ledger.db: permission denied"}), 2,
			[]string{"/data/ledger.db: permission denied"}, nil},
		{"a trace cut by the gap", labBackoff, gappedLog(nil, []string{"Traceback (most recent call last):", `  File "/srv/run.py", line 7, in <module>`, "RuntimeError: ledger file is missing"}), 2,
			[]string{"RuntimeError: ledger file is missing"}, []string{"log_position"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := evidenceLogHarness(t, tc.state, tc.log)
			p := h.preview(t)
			got := logEvidence(t, p)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("evidence lacks %q: %s", w, got)
				}
			}
			for _, w := range tc.without {
				if strings.Contains(got, w) {
					t.Errorf("evidence holds %q: %s", w, got)
				}
			}
			total := int64(0)
			for _, o := range h.options {
				if o.Container != "app" || o.Previous != (tc.state == labBackoff) {
					t.Errorf("read another run: %+v", o)
				}
				total += *o.LimitBytes
			}
			if len(h.options) != tc.reads || total > int64(maxRunLogBytes) {
				t.Errorf("%d reads of up to %d bytes", len(h.options), total)
			}
		})
	}
}

// A secret that only one part of the log labels is masked in every part.
func TestEvidenceMasksASecretAcrossUnreadRecords(t *testing.T) {
	const secret = "Falcon-Meadow-41"
	h, _ := evidenceLogHarness(t, labBackoff, gappedLog([]string{"INFO opening ledger with password=" + secret}, []string{"FATAL Unable to open ledger file /data/" + secret + "/ledger.db: permission denied"}))
	p := h.preview(t)
	if got := logEvidence(t, p); !strings.Contains(got, "permission denied") || strings.Contains(p.Disclosure.Body, secret) {
		t.Fatalf("evidence %s", got)
	}
}

// Nothing is kept of a log whose run changed while it was read, or whose run
// could not be confirmed. Neither is read again from another run.
func TestEvidenceKeepsNothingOfAnotherRun(t *testing.T) {
	for want, change := range map[string]func(*evidenceHarness, *corev1.Pod){
		"run_changed_during_read": func(h *evidenceHarness, pod *corev1.Pod) {
			now := pod.DeepCopy()
			now.Status.ContainerStatuses[0].RestartCount++
			now.Status.ContainerStatuses[0].ContainerID = "containerd://app-next"
			if err := h.client.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), now, pod.Namespace); err != nil {
				t.Error(err)
			}
		},
		"run_not_confirmed": func(h *evidenceHarness, pod *corev1.Pod) {
			if err := h.client.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), pod.Namespace, pod.Name); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(want, func(t *testing.T) {
			h, pod := evidenceLogHarness(t, labUnready, []string{"INFO signer starting", certError})
			read := h.readLog
			h.readLog = func(o *corev1.PodLogOptions) string {
				text := read(o)
				change(h, pod)
				return text
			}
			p := h.preview(t)
			if got := logEvidence(t, p); !strings.Contains(got, "source_unavailable="+want) || strings.Contains(p.Disclosure.Body, "tls.crt") || len(h.options) != 1 {
				t.Fatalf("%d reads, evidence %s", len(h.options), got)
			}
		})
	}
}

// When only the start could be read, its failure is sent as one that records
// not read follow.
func TestEvidenceSurvivesAFailedTailRead(t *testing.T) {
	h, _ := evidenceLogHarness(t, labUnready, gappedLog([]string{certError}, nil))
	next := h.srv.podLogReader
	h.srv.podLogReader = func(ctx context.Context, c kubernetes.Interface, ns, pod string, o *corev1.PodLogOptions) ([]byte, error) {
		if o.TailLines != nil {
			return nil, errors.New("connection reset")
		}
		return next(ctx, c, ns, pod, o)
	}
	if got := logEvidence(t, h.preview(t)); !strings.Contains(got, "log_position=before_unexamined_records") || !strings.Contains(got, "/certs/tls.crt not found") {
		t.Fatalf("evidence %s", got)
	}
}

// Evidence shares the bound on log analyses that run at once.
func TestEvidenceWaitsForNoAnalysisSlot(t *testing.T) {
	h, _ := evidenceLogHarness(t, labUnready, []string{certError})
	for range maxLocalAnalyses {
		h.srv.localAnalyses.acquire()
	}
	if rec := h.post("/api/warroom/ai-evidence-preview", url.Values{"issue": {h.selector}}); rec.Code != http.StatusTooManyRequests || h.reads != 0 {
		t.Fatalf("status %d after %d reads: %s", rec.Code, h.reads, rec.Body)
	}
	h.srv.localAnalyses.release()
	if h.preview(t); h.srv.localAnalyses.active.Load() != maxLocalAnalyses-1 {
		t.Fatal("the slot was not released")
	}
}
