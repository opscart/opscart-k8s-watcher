package investigation

import (
	"context"
	"errors"
	"go/parser"
	gotoken "go/token"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAssessRejectsInput(t *testing.T) {
	foreign := func(e *Evidence) { e.Cluster = "cluster-b" }
	for _, tc := range []struct {
		name string
		in   Input
		want error
	}{
		{"foreign cluster with identical pod", baseInput(probe(), with(token(ExpiryNone), foreign)),
			ErrForeignCluster},
		{"foreign runbook", baseInput(probe(), with(runbook(), foreign)), ErrForeignCluster},
		{"foreign pod snapshot",
			input(func(in *Input) { in.Pod.Cluster = "cluster-b" }, probe()), ErrForeignCluster},
		{"pod snapshot without cluster",
			input(func(in *Input) { in.Pod.Cluster = "" }, probe()), ErrInvalidInput},
		{"scope without cluster",
			input(func(in *Input) { in.Scope.Cluster = ""; in.Pod.Cluster = "" }), ErrInvalidInput},
		{"no assessment time", input(func(in *Input) { in.Now = time.Time{} }), ErrInvalidInput},
		{"pod in another namespace",
			input(func(in *Input) { in.Pod.Namespace = "other" }, probe()), ErrInvalidInput},
		{"pod without namespace",
			input(func(in *Input) { in.Pod.Namespace = "" }, probe()), ErrInvalidInput},
		{"pod collected after assessment",
			input(func(in *Input) { in.Pod.CollectedAt = at(61) }, probe()), ErrInvalidInput},
		{"run started after pod collection", input(func(in *Input) {
			in.Pod.Containers[0].Run.StartedAt = at(46)
		}, probe()), ErrInvalidInput},
		{"duplicate container", input(func(in *Input) {
			in.Pod.Containers[1].Name = "app"
		}, probe()), ErrInvalidInput},
		{"negative window", input(func(in *Input) { in.Window = -time.Second }), ErrInvalidInput},
		{"log text as an ID", baseInput(with(probe(), func(e *Evidence) {
			e.ID = "status=401 detail=invalid_client"
		})), ErrInvalidInput},
		{"command as an ID", baseInput(with(probe(), func(e *Evidence) {
			e.ID = "kubectl;rm"
		})), ErrInvalidInput},
		{"overlong ID", baseInput(with(probe(), func(e *Evidence) {
			e.ID = strings.Repeat("a", maxIDLength+1)
		})), ErrInvalidInput},
		{"duplicate ID", baseInput(probe(), with(token(ExpiryNone), func(e *Evidence) {
			e.ID = "ev-probe"
		})), ErrInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Assess(context.Background(), tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if !reflect.DeepEqual(out, Assessment{}) {
				t.Errorf("output built for rejected input: %+v", out)
			}
		})
	}
}

// Positive controls for the pod snapshot checks: boundary values are accepted.
func TestAssessAcceptsConsistentPod(t *testing.T) {
	for name, edit := range map[string]func(*Input){
		"collected at assessment time": func(in *Input) { in.Pod.CollectedAt = in.Now },
		"run started at collection": func(in *Input) {
			in.Pod.Containers[1].Run.StartedAt = at(45)
		},
		"collection time unknown": func(in *Input) { in.Pod.CollectedAt = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			if out := assess(t, input(edit, probe())); out.Next == nil {
				t.Errorf("stop = %s", out.Stop)
			}
		})
	}
}

// Each binding gate has a negative case and a positive control.
func TestAssessBindingGates(t *testing.T) {
	correlated := plus(podState, CodeTokenRejected, CodeFailuresProximate)
	idp := func(name string, in Input, codes []Code, gaps ...GapCode) scenario {
		return scenario{name: name, in: in, codes: codes, gaps: append(gaps, GapCauseUnverified),
			next: CheckIdentityProvider, on: "app", by: []string{"ev-probe", "ev-token"},
			stop: StopProposed}
	}
	read := func(name string, in Input, codes []Code, gaps ...GapCode) scenario {
		return scenario{name: name, in: in, codes: codes, gaps: gaps,
			next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed}
	}
	dependency := func(name string, in Input, codes []Code, gaps ...GapCode) scenario {
		return scenario{name: name, in: in, codes: codes, gaps: gaps,
			next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed}
	}
	start := func(s int) func(*Input) {
		return func(in *Input) { in.Pod.Containers[0].Run.StartedAt = at(s) }
	}
	scoped := func(edit func(*Evidence)) Evidence {
		return with(runbook(), func(e *Evidence) {
			e.Cluster, e.Namespace = "cluster-a", "shop"
			if edit != nil {
				edit(e)
			}
		})
	}
	tokenAt := func(edit func(*Evidence)) Evidence { return with(token(ExpiryNone), edit) }
	noIDs := func(in *Input) { in.Pod.Containers[0].Run.ContainerID = "" }
	for _, tc := range []scenario{
		idp("control: token at the current start", input(start(35), probe(), token(ExpiryNone)),
			correlated),
		read("matching ID cannot override a time before start",
			input(start(39), probe(), token(ExpiryNone)), podState, GapInconsistentTime),
		idp("control: token collected when it was logged",
			input(nil, probe(), tokenAt(func(e *Evidence) { e.CollectedAt = e.At })), correlated),
		read("token timed after its collection",
			input(nil, probe(), tokenAt(func(e *Evidence) { e.CollectedAt = at(1) })),
			podState, GapInconsistentTime),
		read("probe timed after assessment",
			input(nil, probe(), with(probe(), func(e *Evidence) {
				e.ID, e.At, e.CollectedAt = "ev-probe-1", at(61), at(61)
			})), podState, GapFutureTime),
		dependency("application log without run IDs is not correlated",
			input(noIDs, probe(), tokenAt(func(e *Evidence) { e.ContainerID = "" })),
			plus(podState, CodeTokenRejected), GapRunUnconfirmed),
		dependency("token without ID against a known run is not correlated",
			input(nil, probe(), tokenAt(func(e *Evidence) { e.ContainerID = "" })),
			plus(podState, CodeTokenRejected), GapRunUnconfirmed),
		idp("control: probe event without runtime ID binds by time",
			input(nil, with(probe(), func(e *Evidence) { e.ContainerID = "" }),
				token(ExpiryNone)), correlated),
		{name: "probe with another runtime ID", stop: StopNoSupport,
			in:   input(nil, with(probe(), func(e *Evidence) { e.ContainerID = "cid-app-0" })),
			gaps: []GapCode{GapNoProbe, GapPreviousRun}},
		read("control: runbook with matching explicit scope",
			input(nil, probe(), scoped(nil)), []Code{CodeDependencyDoc, CodeRunningUnready,
				CodeProbeFailed}),
		read("runbook scoped to another namespace",
			input(nil, probe(), scoped(func(e *Evidence) { e.Namespace = "other" })),
			podState, GapOtherTarget),
		read("runbook collected after assessment",
			input(nil, probe(), scoped(func(e *Evidence) { e.CollectedAt = at(90) })),
			podState, GapFutureTime),
		read("runbook timed after its collection",
			input(nil, probe(), scoped(func(e *Evidence) { e.At = at(20) })),
			podState, GapInconsistentTime),
		read("runbook for a pod", input(nil, probe(), scoped(func(e *Evidence) {
			e.PodUID = "uid-1"
		})), podState, GapUnsupported),
	} {
		t.Run(tc.name, func(t *testing.T) { check(t, tc) })
	}
}

func TestAssessInterrupted(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want StopReason
	}{{"canceled", canceled, StopCanceled}, {"deadline", expired, StopDeadline}} {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput(probe(), token(ExpiryNone))
			out, err := Assess(tc.ctx, in)
			if err != nil {
				t.Fatal(err)
			}
			// A timeout alone does not establish that acquisition is stale.
			if out.Stop != tc.want || out.Next != nil || len(out.Observations) != 0 ||
				len(out.Gaps) != 0 {
				t.Errorf("out = %+v", out)
			}
			if out.Target.Cluster != "cluster-a" || out.AssessedAt != in.Now {
				t.Errorf("binding = %+v at %v", out.Target, out.AssessedAt)
			}
		})
	}
}

func clone(in Input) Input {
	in.Pod.Containers = slices.Clone(in.Pod.Containers)
	in.Evidence = slices.Clone(in.Evidence)
	return in
}

func TestAssessDeterministicAndPure(t *testing.T) {
	in := input(func(in *Input) { in.Scope.Episode = Episode{} }, runbook(), token(ExpiryReported),
		probe(), logRead(ReadLines), with(token(ExpiryNone), func(e *Evidence) {
			e.ID, e.Container, e.ContainerID = "ev-sidecar", "proxy", "cid-proxy-1"
		}))
	before := clone(in)
	first, err := Assess(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, before) {
		t.Fatal("input modified")
	}
	reversed := clone(in)
	slices.Reverse(reversed.Evidence)
	for i, variant := range []Input{in, reversed} {
		out, err := Assess(context.Background(), variant)
		if err != nil || !reflect.DeepEqual(out, first) {
			t.Fatalf("run %d differs: %+v\nwant %+v", i, out, first)
		}
	}
	// Results never share storage with the input.
	first.Observations[0].Support[0] = "changed"
	first.Next.Support[0] = "changed"
	if !reflect.DeepEqual(in, before) {
		t.Fatal("result aliases input")
	}
}

func TestAssessLatestEvidenceWins(t *testing.T) {
	older := with(probe(), func(e *Evidence) { e.ID, e.At, e.Status = "ev-probe-0", at(20), 500 })
	// Reads are ordered by when they were attempted, not by their last line.
	empty := with(logRead(ReadEmpty), func(e *Evidence) {
		e.ID, e.At, e.CollectedAt = "ev-log-0", at(42), at(42)
	})
	out, err := Assess(context.Background(), baseInput(older, probe(), empty, logRead(ReadLines)))
	if err != nil {
		t.Fatal(err)
	}
	o, _ := find(out, CodeProbeFailed)
	if !slices.Equal(o.Support, []string{"ev-probe"}) || o.Status != 503 {
		t.Errorf("probe = %+v", o)
	}
	if _, ok := find(out, CodeLogEmpty); ok {
		t.Error("superseded empty read reported")
	}
	if out.Next == nil || out.Next.Check != CheckReadinessDep {
		t.Errorf("next = %+v", out.Next)
	}
}

func TestBindRun(t *testing.T) {
	run := Run{ContainerID: "cid-2", StartedAt: at(20)}
	for _, tc := range []struct {
		name  string
		run   Run
		id    string
		when  time.Time
		match runMatch
		gap   GapCode
	}{
		{"matching ID", run, "cid-2", at(30), runByID, ""},
		{"matching ID at start", run, "cid-2", at(20), runByID, ""},
		{"matching ID without time", run, "cid-2", time.Time{}, runByID, ""},
		{"matching ID before start", run, "cid-2", at(19), runExcluded, GapInconsistentTime},
		{"mismatched ID after start", run, "cid-1", at(30), runExcluded, GapPreviousRun},
		{"mismatched ID without time", run, "cid-1", time.Time{}, runExcluded, GapPreviousRun},
		{"no ID after start", run, "", at(20), runByTime, ""},
		{"no ID before start", run, "", at(19), runExcluded, GapPreviousRun},
		{"no ID and no time", run, "", time.Time{}, runExcluded, GapUnknownRun},
		{"unknown run", Run{}, "", at(30), runExcluded, GapUnknownRun},
		{"ID without known run ID", Run{StartedAt: at(20)}, "cid-2", at(30), runByTime, ""},
		{"ID and nothing known", Run{}, "cid-2", at(30), runExcluded, GapUnknownRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			match, gap := bindRun(tc.run, tc.id, tc.when)
			if match != tc.match || gap != tc.gap {
				t.Errorf("bindRun = %v, %q; want %v, %q", match, gap, tc.match, tc.gap)
			}
		})
	}
}

// The package is a pure planner: it may import only these standard packages,
// so it cannot reach the network, a cluster, a process or the file system.
func TestPackageImports(t *testing.T) {
	allowed := []string{"context", "errors", "slices", "strings", "time"}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !slices.Contains(allowed, path) {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}

func TestAssessRejectsMalformedEpisodes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		episode Episode
	}{
		{"future", Episode{FirstSeen: at(61)}},
		{"partial", Episode{Reopens: 3}},
		{"negative reopens", Episode{FirstSeen: at(40), Reopens: -1}},
	} {
		for _, target := range []string{"scope", "evidence"} {
			t.Run(tc.name+"/"+target, func(t *testing.T) {
				in := baseInput(probe(), token(ExpiryNone))
				if target == "scope" {
					in.Scope.Episode = tc.episode
				} else {
					in.Evidence[1].Episode = tc.episode
				}
				out, err := Assess(context.Background(), in)
				if err != ErrInvalidInput || !reflect.DeepEqual(out, Assessment{}) {
					t.Fatalf("expected invalid input and empty result, got %v, %v", err, codes(out))
				}
			})
		}
	}
}

func TestUnattributedProbeCandidateRun(t *testing.T) {
	for _, selected := range []string{"", "app"} {
		for _, offset := range []int{-1, 0, 1} {
			in := baseInput(with(probe(), noFieldPath))
			in.Selected = selected
			in.Pod.Containers[0].Run.StartedAt = at(40 - offset)
			out, err := Assess(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			o, ok := find(out, CodeProbeFailed)
			if !ok || o.Target.Container != "" {
				t.Fatal("probe must remain pod scoped")
			}
			if offset < 0 {
				if out.Next != nil || out.Stop != StopAmbiguous ||
					!slices.Contains(gapCodes(out), GapBeforeCandidate) {
					t.Fatal("older probe should not drive a current-run read")
				}
			} else if out.Next == nil || out.Next.Check != CheckCurrentLog {
				t.Fatal("eligible candidate lost")
			}
		}
	}
}
