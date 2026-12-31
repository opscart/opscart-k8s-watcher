package clusterstate

import (
	"fmt"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func daemonSets(names ...string) []*appsv1.DaemonSet {
	out := []*appsv1.DaemonSet{}
	for _, name := range names {
		out = append(out, &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: name}})
	}
	return out
}

// Only a current inventory makes absence evidence. An unregistered kind and
// every failing state must not, whatever the slice looks like.
func TestKindHealthSaysWhatAnInventoryProves(t *testing.T) {
	for _, tt := range []struct {
		availability     Availability
		current, hasData bool
	}{
		{AvailabilityNotCollected, false, false},
		{AvailabilityPending, false, false},
		{AvailabilityUnavailable, false, false},
		{AvailabilityStale, false, true},
		{AvailabilityRecovering, false, true},
		{AvailabilityCurrent, true, true},
		{"", false, false},
	} {
		h := KindHealth{Availability: tt.availability}
		if h.Current() != tt.current || h.HasInventory() != tt.hasData {
			t.Errorf("%q: Current=%v HasInventory=%v, want %v %v",
				tt.availability, h.Current(), h.HasInventory(), tt.current, tt.hasData)
		}
	}
	if got := NewClusterState("a").Publish().KindHealth("ConfigMaps"); got.Availability != AvailabilityNotCollected {
		t.Fatalf("unregistered kind = %+v, want not collected", got)
	}
}

func TestSetKindHealthReportsChangesAndKeepsSince(t *testing.T) {
	s := NewClusterState("a")
	if !s.SetKindHealth(ResourceDaemonSets, AvailabilityStale, FailureUnreachable) {
		t.Fatal("first value must report a change")
	}
	since := s.Publish().KindHealth(ResourceDaemonSets).Since
	if since.IsZero() {
		t.Fatal("Since not recorded")
	}
	if s.SetKindHealth(ResourceDaemonSets, AvailabilityStale, FailureUnreachable) {
		t.Fatal("the same value must not report a change")
	}
	time.Sleep(time.Millisecond)
	if !s.SetKindHealth(ResourceDaemonSets, AvailabilityStale, FailurePermission) {
		t.Fatal("a new failure category is a change")
	}
	got := s.Publish().KindHealth(ResourceDaemonSets)
	if got.Failure != FailurePermission || !got.Since.Equal(since) {
		t.Fatalf("%+v: a new reason must not make stale data look newer", got)
	}
}

// A published snapshot keeps the inventory and the availability it was
// published with, whatever happens afterward.
func TestSnapshotKeepsKindHealthWithItsInventory(t *testing.T) {
	s := NewClusterState("a")
	s.Update(ClusterResources{DaemonSets: daemonSets("agent")})
	s.SetKindHealth(ResourceDaemonSets, AvailabilityCurrent, FailureNone)
	before := s.Publish()

	s.SetKindHealth(ResourceDaemonSets, AvailabilityStale, FailurePermission)
	s.Update(ClusterResources{DaemonSets: daemonSets()})
	after := s.Publish()

	if !before.KindHealth(ResourceDaemonSets).Current() || len(before.Resources().DaemonSets) != 1 {
		t.Fatal("a later change reached a published snapshot")
	}
	if after.KindHealth(ResourceDaemonSets).Availability != AvailabilityStale || len(after.Resources().DaemonSets) != 0 {
		t.Fatal("the later snapshot lacks the change")
	}
	handed := before.Resources().DaemonSets
	handed[0] = nil
	if before.Resources().DaemonSets[0] == nil {
		t.Fatal("a caller's edit reached the snapshot")
	}
}

func TestPublishQuietlyKeepsGenerationWithoutSignal(t *testing.T) {
	s := NewClusterState("a")
	first := s.Publish()
	<-s.Publications()
	s.SetKindHealth(ResourceDaemonSets, AvailabilityCurrent, FailureNone)
	quiet := s.PublishQuietly()
	if s.Latest() != quiet || !quiet.KindHealth(ResourceDaemonSets).Current() {
		t.Fatal("Latest does not show the quiet change")
	}
	if quiet.Generation() != first.Generation() || !quiet.PublishedAt().Equal(first.PublishedAt()) {
		t.Fatalf("generation %d at %s, want analysis identity %d at %s unchanged",
			quiet.Generation(), quiet.PublishedAt(), first.Generation(), first.PublishedAt())
	}
	if first.KindHealth(ResourceDaemonSets).Current() {
		t.Fatal("the earlier snapshot changed")
	}
	select {
	case <-s.Publications():
		t.Fatal("a quiet publication woke the coordinator")
	default:
	}
	s.Publish()
	s.PublishQuietly()
	select {
	case <-s.Publications():
	default:
		t.Fatal("a quiet publication swallowed a pending signal")
	}
}

// Run under -race. Writers follow the acquisition layer's order (inventory,
// then CURRENT; failure mark first when it goes bad), so no snapshot may
// show CURRENT with an inventory other than the one it was set for.
func TestConcurrentSnapshotsPairHealthWithInventory(t *testing.T) {
	s := NewClusterState("a")
	s.SetKindHealth(ResourceDaemonSets, AvailabilityPending, FailureNone)
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snap := s.PublishQuietly()
				n, h := len(snap.Resources().DaemonSets), snap.KindHealth(ResourceDaemonSets)
				if h.Current() && n != 2 {
					t.Errorf("generation %d is CURRENT with %d objects, want 2", snap.Generation(), n)
					return
				}
			}
		}()
	}
	for i := range 500 {
		s.Update(ClusterResources{DaemonSets: daemonSets("a", fmt.Sprint(i))})
		s.SetKindHealth(ResourceDaemonSets, AvailabilityCurrent, FailureNone)
		s.SetKindHealth(ResourceDaemonSets, AvailabilityStale, FailureUnreachable)
		s.Update(ClusterResources{DaemonSets: daemonSets("a")})
	}
	close(stop)
	readers.Wait()
}
