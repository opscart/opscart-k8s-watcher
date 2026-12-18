package investigation

import (
	"context"
	"slices"
	"testing"
	"time"
)

// The synthetic scenario: at T0 app starts alongside proxy. App is running,
// unready and has not restarted. At T0+40s a readiness probe attributed to app
// reports HTTP 503. Log analysis may find a same-run token 401 at T0+35s.
var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func at(seconds int) time.Time { return t0.Add(time.Duration(seconds) * time.Second) }

func episode() Episode { return Episode{FirstSeen: at(40), Reopens: 0} }

func baseInput(evidence ...Evidence) Input {
	return Input{
		Now:    at(60),
		Window: 30 * time.Second,
		Budget: 3,
		Scope: Scope{Cluster: "cluster-a", Namespace: "shop", Workload: "wl-7f3a",
			Episode: episode()},
		Pod: Pod{ID: "pod-status", Cluster: "cluster-a", Namespace: "shop", UID: "uid-1",
			CollectedAt: at(45), Containers: []Container{
				{Name: "app", Running: true, Ready: false, Run: Run{ContainerID: "cid-app-1",
					StartedAt: t0, Restarts: 0, RestartsKnown: true}},
				{Name: "proxy", Running: true, Ready: true, Run: Run{ContainerID: "cid-proxy-1",
					StartedAt: t0, Restarts: 0, RestartsKnown: true}},
			}},
		Evidence: evidence,
	}
}

func podItem(id string, kind Kind, container string) Evidence {
	return Evidence{ID: id, Kind: kind, Cluster: "cluster-a", Namespace: "shop",
		PodUID: "uid-1", Container: container}
}

func probe() Evidence {
	ev := podItem("ev-probe", KindReadinessProbe, "app")
	ev.At, ev.CollectedAt, ev.Status = at(40), at(41), 503
	return ev
}

func token(expiry Expiry) Evidence {
	ev := podItem("ev-token", KindTokenFailure, "app")
	ev.ContainerID, ev.At, ev.CollectedAt, ev.Status, ev.Expiry = "cid-app-1", at(35), at(50),
		401, expiry
	return ev
}

func logRead(outcome ReadOutcome) Evidence {
	ev := podItem("ev-log", KindLogRead, "app")
	ev.ContainerID, ev.At, ev.CollectedAt, ev.Outcome = "cid-app-1", at(50), at(50), outcome
	return ev
}

func runbook() Evidence {
	return Evidence{ID: "rb-1", Kind: KindRunbook, Workload: "wl-7f3a", Version: "v3",
		CollectedAt: at(10)}
}

func with(ev Evidence, edit func(*Evidence)) Evidence {
	edit(&ev)
	return ev
}

func codes(out Assessment) []Code {
	var cs []Code
	for _, o := range out.Observations {
		cs = append(cs, o.Code)
	}
	return cs
}

func gapCodes(out Assessment) []GapCode {
	var gs []GapCode
	for _, g := range out.Gaps {
		gs = append(gs, g.Code)
	}
	return gs
}

func find(out Assessment, code Code) (Observation, bool) {
	for _, o := range out.Observations {
		if o.Code == code {
			return o, true
		}
	}
	return Observation{}, false
}

// Every observation code has one source and one strength. A source never
// raises strength: an application log line stays a report, including its HTTP
// status, and a runbook stays documentation. Kubernetes facts are observed.
var origin = map[Code][2]string{
	CodeRunningUnready:    {string(SourcePodStatus), string(StrengthObserved)},
	CodeProbeFailed:       {string(SourceKubeletEvent), string(StrengthObserved)},
	CodeLogEmpty:          {string(SourceContainerLog), string(StrengthObserved)},
	CodeTokenRejected:     {string(SourceContainerLog), string(StrengthReported)},
	CodeExpiryReported:    {string(SourceContainerLog), string(StrengthReported)},
	CodeExpirySimulated:   {string(SourceContainerLog), string(StrengthSimulated)},
	CodeDependencyDoc:     {string(SourceRunbook), string(StrengthDocumented)},
	CodeFailuresProximate: {string(SourceDerived), string(StrengthCorrelated)},
}

// Gap codes that exclude an item from current support. An ambiguous probe event
// is still reported, unattributed, so it is not listed.
var exclusions = []GapCode{GapPriorEpisode, GapHistoryMissing, GapReplacedPod, GapUnknownPod,
	GapUnknownCluster, GapOtherTarget, GapOtherContainer, GapUnknownRun, GapPreviousRun,
	GapFutureTime, GapInconsistentTime, GapUnsupported, GapRunbookMismatch, GapNoProbe}

// checkInvariants asserts properties every result must have.
func checkInvariants(t *testing.T, in Input, out Assessment) {
	t.Helper()
	known := map[string]bool{in.Pod.ID: true}
	for _, ev := range in.Evidence {
		known[ev.ID] = true
	}
	excluded := map[string]bool{}
	for _, g := range out.Gaps {
		if slices.Contains(exclusions, g.Code) {
			for _, id := range g.Support {
				excluded[id] = true
			}
		}
	}
	supports := [][]string{}
	for _, o := range out.Observations {
		want, ok := origin[o.Code]
		if !ok || string(o.Source) != want[0] || string(o.Strength) != want[1] {
			t.Errorf("observation %s has source %s and strength %s", o.Code, o.Source, o.Strength)
		}
		if o.Target.Cluster != in.Scope.Cluster {
			t.Errorf("observation %s bound to cluster %q", o.Code, o.Target.Cluster)
		}
		supports = append(supports, o.Support)
	}
	if (out.Next != nil) != (out.Stop == StopProposed) {
		t.Errorf("next %v with stop %s", out.Next, out.Stop)
	}
	if out.Next != nil {
		supports = append(supports, out.Next.Support)
		if out.Next.Target.Cluster != in.Scope.Cluster {
			t.Errorf("next check bound to cluster %q", out.Next.Target.Cluster)
		}
	}
	for _, ids := range supports {
		if len(ids) == 0 {
			t.Error("result without support")
		}
		for _, id := range ids {
			if !known[id] || excluded[id] {
				t.Errorf("support %s is unknown or excluded", id)
			}
		}
	}
}

func assess(t *testing.T, in Input) Assessment {
	t.Helper()
	out, err := Assess(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, in, out)
	return out
}

func hasGap(out Assessment, code GapCode) bool {
	for _, g := range out.Gaps {
		if g.Code == code {
			return true
		}
	}
	return false
}
