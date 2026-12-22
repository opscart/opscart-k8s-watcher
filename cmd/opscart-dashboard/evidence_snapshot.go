package main

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

const (
	evidenceSnapshotTTL      = 15 * time.Minute
	evidenceSnapshotCapacity = 32
)

// evidenceSnapshot is the complete sanitized evidence an operator previewed for one
// issue. Investigate sends exactly this set; the cluster is not read again, so a
// restart after the preview can never substitute another container run. The pod UID is local only.
// Sanitized items are held, in memory, until the snapshot expires.
type evidenceSnapshot struct {
	id, cluster, selector string
	captured              time.Time
	baseHash              string
	focus                 investigationFocus // the container and run the operator selected
	podUID                string
	disclosure            aianalysis.RequestPreview
	incident              bool
	logTransmission       aianalysis.LogTransmission
	baseRequest           aianalysis.AnalysisRequest
	stableBase            []aianalysis.EvidenceItem
	collected             []aianalysis.EvidenceItem // pod state, events and the log excerpt
	// attempted is set when Investigate is about to send this snapshot to the
	// provider. Whether that request was delivered cannot be established
	// afterwards, so a restored preview of it is never shown as unsent.
	attempted atomic.Bool
	// responded records that the provider endpoint answered the latest
	// failed attempt, which establishes that attempt's delivery.
	responded atomic.Bool
}

// A preview belongs to one incident episode and its published pod identity.
// Preserve the original request fields even when the same issue is rescanned.
func (s *evidenceSnapshot) matches(scan *clusterScan, capture warRoomAICapture) bool {
	old, next := s.baseRequest, capture.Request
	return old.FirstDetected.Equal(next.FirstDetected) && old.ReopenCount == next.ReopenCount &&
		old.ResourceKind == next.ResourceKind && old.ResourceName == next.ResourceName &&
		old.Namespace == next.Namespace && old.IssueType == next.IssueType &&
		old.Severity == next.Severity && old.Cluster == next.Cluster &&
		s.podUID == previewPodUID(scan, capture)
}

func previewPodUID(scan *clusterScan, capture warRoomAICapture) string {
	issue := capture.Selection.Issue
	if issue.IsNode || scan == nil || scan.aiPodEvidence == nil {
		return ""
	}
	return scan.aiPodEvidence.pods[issue.Namespace+"/"+issue.Resource].uid
}

// evidence returns the items in citation order.
func (s *evidenceSnapshot) evidence() []aianalysis.EvidenceItem {
	return mergeIncidentEvidence(s.baseRequest.Evidence, s.collected)
}

type evidenceSnapshotStore struct {
	mu    sync.Mutex
	now   func() time.Time
	items map[string]*evidenceSnapshot
	order []string
}

func newEvidenceSnapshotStore(now func() time.Time) *evidenceSnapshotStore {
	return &evidenceSnapshotStore{now: now, items: map[string]*evidenceSnapshot{}}
}

func (store *evidenceSnapshotStore) put(snapshot *evidenceSnapshot) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	snapshot.id = hex.EncodeToString(raw[:])
	snapshot.captured = store.now()
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked()
	for len(store.order) >= evidenceSnapshotCapacity {
		delete(store.items, store.order[0])
		store.order = store.order[1:]
	}
	store.items[snapshot.id] = snapshot
	store.order = append(store.order, snapshot.id)
	return snapshot.id
}

// get returns the snapshot only for the cluster and issue it was captured for.
func (store *evidenceSnapshotStore) get(id, cluster, selector string) (*evidenceSnapshot, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked()
	snapshot, ok := store.items[id]
	if !ok || snapshot.cluster != cluster || snapshot.selector != selector {
		return nil, false
	}
	return snapshot, true
}

func (store *evidenceSnapshotStore) pruneLocked() {
	kept := store.order[:0]
	for _, id := range store.order {
		if store.now().Sub(store.items[id].captured) > evidenceSnapshotTTL {
			delete(store.items, id)
			continue
		}
		kept = append(kept, id)
	}
	store.order = kept
}

func (srv *server) evidenceSnapshots() *evidenceSnapshotStore {
	srv.snapshotsOnce.Do(func() { srv.snapshots = newEvidenceSnapshotStore(time.Now) })
	return srv.snapshots
}
