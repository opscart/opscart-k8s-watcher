package investigation

import (
	"context"
	"testing"
	"time"
)

// These tests use the existing synthetic INV-1 fixtures. They encode the
// proposed conservative behavior at the planner boundary.
func TestReviewTargetAndTiming(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Input)
	}{
		{"pod namespace conflicts with scope", func(in *Input) {
			in.Pod.Namespace = "other"
		}},
		{"pod snapshot collected in future", func(in *Input) {
			in.Pod.CollectedAt = at(90)
		}},
		{"token predates run despite matching ID", func(in *Input) {
			in.Pod.Containers[0].Run.StartedAt = at(39)
		}},
		{"token observed after collection", func(in *Input) {
			in.Evidence[1].CollectedAt = at(1)
		}},
		{"no fieldPath in multi-container pod", func(in *Input) {
			in.Evidence[0].Container = ""
		}},
		{"missing both run IDs on application log", func(in *Input) {
			in.Pod.Containers[0].Run.ContainerID = ""
			in.Evidence[1].ContainerID = ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput(probe(), token(ExpiryNone))
			tc.edit(&in)
			out, err := Assess(context.Background(), in)
			if err == ErrInvalidInput {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := find(out, CodeFailuresProximate); ok ||
				(out.Next != nil && out.Next.Check == CheckIdentityProvider) {
				t.Error("insufficient target or timing evidence for same-run correlation")
			}
		})
	}
}

func TestReviewRunbookScope(t *testing.T) {
	for _, desc := range []string{"other namespace", "future collection"} {
		t.Run(desc, func(t *testing.T) {
			doc := runbook()
			doc.Cluster = "cluster-a"
			doc.Namespace = "shop"
			if desc == "other namespace" {
				doc.Namespace = "other"
			} else {
				doc.CollectedAt = at(90)
			}
			out, err := Assess(context.Background(), baseInput(probe(), doc))
			if err == ErrInvalidInput {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := find(out, CodeDependencyDoc); ok {
				t.Error("out-of-scope document was used")
			}
		})
	}
}

func TestReviewCurrentLogEligibility(t *testing.T) {
	for _, desc := range []string{"not running", "ambiguous unknown run", "denial without line time"} {
		t.Run(desc, func(t *testing.T) {
			in := baseInput(probe())
			switch desc {
			case "not running":
				in.Pod.Containers[0].Running = false
			case "ambiguous unknown run":
				in.Evidence[0].Container = ""
				in.Pod.Containers[1].Ready = false
				in.Pod.Containers[0].Run = Run{}
				in.Selected = "app"
			case "denial without line time":
				r := logRead(ReadDenied)
				r.ContainerID, r.At = "", time.Time{}
				in.Evidence = append(in.Evidence, r)
			}
			out, err := Assess(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if out.Next != nil && out.Next.Check == CheckCurrentLog {
				t.Error("proposed an ineligible log read")
			}
		})
	}
}

func TestReviewApplicationReport(t *testing.T) {
	out, err := Assess(context.Background(), baseInput(probe(), token(ExpiryNone)))
	if err != nil {
		t.Fatal(err)
	}
	o, ok := find(out, CodeTokenRejected)
	if !ok || o.Strength != StrengthReported {
		t.Error("a token rejection from an app log should remain an application report")
	}
}
