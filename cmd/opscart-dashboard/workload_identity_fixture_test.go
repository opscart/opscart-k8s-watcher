package main

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// controlledIdentities is the podIdentities buildClusterScan would resolve
// for pods whose verified controllers are refs (keyed "namespace/pod").
func controlledIdentities(refs map[string]models.WorkloadRef) map[string]ownership.Identity {
	out := make(map[string]ownership.Identity, len(refs))
	for key, ref := range refs {
		out[key] = ownership.Identity{Namespace: ref.Namespace, Kind: ref.Kind, Name: ref.Name, Evidence: ownership.Controlled}
	}
	return out
}

// standaloneIdentity is the identity of a verified standalone pod.
func standaloneIdentity(namespace, pod string) ownership.Identity {
	return ownership.Identity{Namespace: namespace, Kind: ownership.KindPod, Name: pod, Evidence: ownership.Standalone}
}

// identityHarness is a dashboard server over a temporary SQLite database
// with a fake AI provider, for driving passes, incident persistence and AI
// analysis through the production paths.
type identityHarness struct {
	srv      *server
	db       *store.SQLiteStore
	path     string
	provider *fakeWarRoomAIProvider
}

func newIdentityHarness(t *testing.T) *identityHarness {
	t.Helper()
	path := filepath.Join(t.TempDir(), "identity.db")
	db, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv := newServer([]string{idCluster}, db, 0, true)
	srv.logsEnabled = false
	srv.auth = &authConfig{username: "operator", password: "test-password", source: authSourceEnv}
	srv.aiProvider, srv.aiRuntime = provider, newWarRoomAIRuntime("openai", "synthetic-model")
	srv.aiLogSignalsPreviewCache = newAILogSignalsPreviewCache(aiLogSignalsPreviewCacheCapacity, aiLogSignalsPreviewTTL, time.Now)
	srv.aiOperationCooldown = newAIOperationCooldown(0, time.Now)
	srv.aiTimeout = 5 * time.Second
	return &identityHarness{srv: srv, db: db, path: path, provider: provider}
}

// publish makes scan the latest pass and records it, as acquisition does.
func (h *identityHarness) publish(t *testing.T, scan *clusterScan) {
	t.Helper()
	state := h.srv.getState(idCluster)
	state.mu.Lock()
	state.scan, state.observation = scan, scanObservation{CompletedAt: time.Now()}
	state.lastPersistedAt = time.Time{}
	state.mu.Unlock()
	if !persistAnalysis(state, scan, time.Now(), func() bool { return true }) {
		t.Fatal("pass not recorded")
	}
}

func (h *identityHarness) selection(t *testing.T, scan *clusterScan, pod string) warRoomAISelection {
	t.Helper()
	for _, s := range collectWarRoomAISelections(scan, idCluster, h.db) {
		if s.Issue.Resource == pod && s.Issue.Type == store.IssueCrashLoop {
			return s
		}
	}
	t.Fatalf("%s crash loop is not selectable", pod)
	return warRoomAISelection{}
}

func (h *identityHarness) analyze(t *testing.T, selector string, regenerate bool) string {
	t.Helper()
	target := "/api/warroom/ai-analysis?cluster=" + idCluster
	if regenerate {
		target += "&regenerate=1"
	}
	rec := warRoomAIPost(t, h.srv.newMux(), target, selector, "http://example.com", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("AI analysis = %d: %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}
