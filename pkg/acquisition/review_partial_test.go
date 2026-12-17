package acquisition

import (
	"net/http"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type partialTransport struct {
	http.RoundTripper
	failures *atomic.Int32
	down     *atomic.Bool
}

func (p partialTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if p.down.Load() && strings.HasSuffix(r.URL.Path, "/pods") && r.URL.Query().Get("watch") == "true" {
		p.failures.Add(1)
		return nil, syscall.ECONNREFUSED
	}
	return p.RoundTripper.RoundTrip(r)
}
func TestIndependentPartialPodWatchLoss(t *testing.T) {
	api := newFakeAPI(t)
	var down atomic.Bool
	var failures atomic.Int32
	rt, _ := startOnAPI(t, api.client(t, func(b http.RoundTripper) http.RoundTripper { return partialTransport{b, &failures, &down} }))
	down.Store(true)
	api.dropConnections()
	waitFor(t, 5*time.Second, func() bool { return failures.Load() > 0 })
	p := api.probes.Load()
	time.Sleep(4 * fastLiveness.DetectionBound())
	t.Logf("refused pod watches=%d, successful probes=%d state=%s", failures.Load(), api.probes.Load()-p, acquisition(rt))
	if rt.ClusterState().Latest().Trustworthy() {
		t.Error("still trusted without a Pods watch")
	}
}
