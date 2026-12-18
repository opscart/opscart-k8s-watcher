package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func TestReadinessBudgetHold(t *testing.T) {
	b := newReadinessBudget(readinessLimits{steps: 1, requests: 3, bytes: 10})
	b.hold(1)
	if b.attempt() != nil || b.attempt() != nil || !errors.Is(b.attempt(), errReadinessBudget) {
		t.Fatal("held request consumed")
	}
	if !b.wasRefused() || b.available() != 0 {
		t.Fatal("refusal not recorded")
	}
	b.release()
	if b.attempt() != nil || b.attempt() == nil {
		t.Fatal("released request unusable or ceiling exceeded")
	}
	if !b.step() || b.step() || b.stepsLeft() != 0 {
		t.Fatal("step ceiling")
	}
	if b.chargeBytes(-1) || b.chargeBytes(11) || !b.chargeBytes(10) || b.chargeBytes(1) {
		t.Fatal("byte ceiling")
	}
	if b.usage() != (readinessUsage{Steps: 1, Requests: 3, LogBytes: 10}) {
		t.Fatalf("usage %+v", b.usage())
	}
}

// scriptedAPI is a fake API server transport: it answers 429 with
// Retry-After 0 for the first throttle attempts, then the pod. It never
// dials.
type scriptedAPI struct {
	throttle int
	attempts int
}

func (s *scriptedAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	s.attempts++
	header := http.Header{"Content-Type": []string{"application/json"}}
	if s.attempts <= s.throttle {
		header.Set("Retry-After", "0")
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: header, Request: req,
			Body: io.NopCloser(strings.NewReader(`{"kind":"Status","apiVersion":"v1","status":"Failure","code":429}`))}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Header: header, Request: req,
		Body: io.NopCloser(strings.NewReader(`{"kind":"Pod","apiVersion":"v1","metadata":{"name":"p","uid":"u"}}`))}, nil
}

func budgetClient(t *testing.T, api http.RoundTripper, b *readinessBudget) kubernetes.Interface {
	t.Helper()
	client, err := kubernetes.NewForConfig(&rest.Config{Host: "http://apiserver.invalid",
		Transport: api, WrapTransport: b.wrap})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// client-go's own retries pass the transport boundary: each is charged, and
// an attempt beyond the ceiling never reaches the API server.
func TestReadinessBudgetTransportRetries(t *testing.T) {
	api := &scriptedAPI{throttle: 2}
	b := newReadinessBudget(readinessLimits{requests: 8})
	pod, err := budgetClient(t, api, b).CoreV1().Pods("ns").Get(t.Context(), "p", metav1.GetOptions{})
	if err != nil || pod.UID != "u" || api.attempts != 3 || b.usage().Requests != 3 {
		t.Fatalf("attempts %d charged %d err %v", api.attempts, b.usage().Requests, err)
	}

	api = &scriptedAPI{throttle: 5}
	b = newReadinessBudget(readinessLimits{requests: 3})
	b.hold(1)
	_, err = budgetClient(t, api, b).CoreV1().Pods("ns").Get(t.Context(), "p", metav1.GetOptions{})
	if !errors.Is(err, errReadinessBudget) || api.attempts != 2 || b.usage().Requests != 2 || !b.wasRefused() {
		t.Fatalf("attempts %d charged %d err %v", api.attempts, b.usage().Requests, err)
	}
}

// Retries in the fake reader spend the same budget, and a short remaining
// budget fails closed in each phase.
func TestReadinessBudgetExecution(t *testing.T) {
	cases := []struct {
		name     string
		requests int
		retries  map[string]int
		stop     readinessStop
		want     calls
		discard  bool
	}{
		{"retries within ceiling", 8, map[string]int{"pod": 1, "log": 1}, stopCollected, calls{1, 2, 1, 6, 6}, false},
		{"exact ceiling", 3, nil, stopCollected, calls{1, 2, 1, 3, 3}, false},
		{"precheck retry leaves no read", 3, map[string]int{"pod": 1}, stopBudget, calls{1, 1, 0, 2, 2}, false},
		{"read retry cannot take reserve", 3, map[string]int{"log": 1}, stopBudget, calls{1, 1, 1, 2, 2}, true},
		{"postcheck retry exhausts", 4, map[string]int{"pod": 1}, stopBudget, calls{1, 2, 1, 4, 4}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			h.limits.requests = tc.requests
			h.reader.retries = tc.retries
			h.reader.log = linesWith(signal401(35))
			run := h.run(readinessRequestFixture())
			if run.stop != tc.stop || run.discarded != tc.discard {
				t.Fatalf("stop %s discarded %v", run.stop, run.discarded)
			}
			if c := h.calls(run); c != tc.want {
				t.Fatalf("calls %+v", c)
			}
			if tc.stop != stopCollected && run.final != nil {
				t.Fatal("result accepted beyond budget")
			}
		})
	}
	t.Run("bytes", func(t *testing.T) {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		h.limits.bytes = 1024
		h.reader.log = linesWith(signal401(35)) // reports 4096 bytes
		run := h.run(readinessRequestFixture())
		if h.reader.logReqs[0].maxBytes != 1024 || run.stop != stopViolation || run.usage.LogBytes != 0 {
			t.Fatalf("stop %s usage %+v", run.stop, run.usage)
		}
	})
}
