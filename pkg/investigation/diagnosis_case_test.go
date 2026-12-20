package investigation

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// subjectFixture is one synthetic investigated workload. Rule tests run
// against every subject, so no rule can depend on a fixture's names.
type subjectFixture struct {
	cluster, namespace, kind, workload, podName string
}

var subjects = []subjectFixture{
	{"cluster-a", "shop", "Deployment", "checkout", "checkout-7d9f-abcde"},
	{"prod-eu-2", "billing", "StatefulSet", "ledger", "ledger-0"},
}

func (s subjectFixture) scope() Target { return Target{Cluster: s.cluster, Namespace: s.namespace} }

func (s subjectFixture) pod() Target {
	t := s.scope()
	t.PodName = s.podName
	return t
}

func (s subjectFixture) container(name string, recency Recency) Target {
	t := s.pod()
	t.Container, t.Recency = name, recency
	return t
}

// owner is a target owned by the subject workload.
func (s subjectFixture) owner() Target {
	t := s.scope()
	t.WorkloadKind, t.WorkloadName = s.kind, s.workload
	return t
}

// newCase numbers observations o1, o2, ... in collection order unless an
// observation already has an ID.
func (s subjectFixture) newCase(evidence ...Observation) Case {
	for i := range evidence {
		if evidence[i].ID == "" {
			evidence[i].ID = "o" + strconv.Itoa(i+1)
		}
	}
	return Case{ID: "inv-" + s.workload, Generation: 7, CapturedAt: at(45), AssessedAt: at(60),
		Target: Target{Cluster: s.cluster, Namespace: s.namespace, WorkloadKind: s.kind,
			WorkloadName: s.workload, Episode: episode()},
		Evidence: evidence}
}

func obsRequest(t Target, status int, d Detail) Observation {
	return Observation{Code: CodeRequestFailed, Source: SourceContainerLog,
		Strength: StrengthReported, Target: t, Status: status, Detail: d}
}

func obsInit(t Target) Observation {
	return Observation{Code: CodeInitContainer, Source: SourceConfig, Strength: StrengthObserved,
		Target: t}
}

func obsClaim(code Code, t Target, claim, cause string) Observation {
	return Observation{Code: code, Source: SourceResource, Strength: StrengthObserved, Target: t,
		Detail: Detail{Resource: Ref{Kind: "PersistentVolumeClaim", Name: claim}, Reason: cause}}
}

func obsScheduling(code Code, t Target) Observation {
	src := SourceClusterEvent
	if code == CodePodUnscheduled {
		src = SourcePodStatus
	}
	return Observation{Code: code, Source: src, Strength: StrengthObserved, Target: t}
}

func obsRoute(t Target, dependency, operation, method, path string) Observation {
	return Observation{Code: CodeRouteDeclared, Source: SourceConfig, Strength: StrengthDocumented,
		Target: t, Detail: Detail{Dependency: dependency, Operation: operation, Method: method,
			Path: path}}
}

func tokenDetail(dependency string, expiry Expiry) Detail {
	return Detail{Operation: "acquire_token", Dependency: dependency, Expiry: expiry}
}

type diagnose func(Case) (Result, bool, error)

var rules = map[string]diagnose{"token": DiagnoseToken, "volume": DiagnoseVolume,
	"route": DiagnoseRoute}

// mustMatch runs a rule that must apply and checks the result's contract.
func mustMatch(t *testing.T, rule diagnose, c Case) Result {
	t.Helper()
	r, ok, err := rule(c)
	if err != nil || !ok {
		t.Fatalf("matched=%v err=%v", ok, err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("result invalid: %v", err)
	}
	if r.ID != c.ID || r.Target != c.Target || r.Generation != c.Generation {
		t.Error("result lost the case identity")
	}
	return r
}

func mustNotMatch(t *testing.T, rule diagnose, c Case) {
	t.Helper()
	r, ok, err := rule(c)
	if err != nil || ok || !reflect.DeepEqual(r, Result{}) {
		t.Fatalf("matched=%v err=%v result=%+v", ok, err, r)
	}
}

func action(t *testing.T, r Result, kind ActionKind) Recommendation {
	t.Helper()
	for _, a := range r.Recommendations {
		if a.Kind == kind {
			return a
		}
	}
	t.Fatalf("no %s recommendation", kind)
	return Recommendation{}
}

func hasAction(r Result, kind ActionKind) bool {
	for _, a := range r.Recommendations {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

// everyRuleCase holds evidence each rule would diagnose.
func everyRuleCase(s subjectFixture) Case {
	return s.newCase(
		obsRequest(s.container("app", RecencyCurrent), 401, tokenDetail("idp", ExpiryNone)),
		obsScheduling(CodeSchedulingFailed, s.scope()),
		obsClaim(CodeClaimNotFound, s.pod(), "data", ""),
		obsRequest(s.container("app", RecencyCurrent), 404, Detail{Outbound: true,
			Dependency: "orders", Method: "GET", Path: "/v1/orders"}),
	)
}

// T14: identical evidence from another cluster is rejected, never merged.
func TestDiagnoseRejectsForeignCluster(t *testing.T) {
	s := subjects[0]
	for name, rule := range rules {
		t.Run(name, func(t *testing.T) {
			mustMatch(t, rule, everyRuleCase(s))
			c := everyRuleCase(s)
			c.Evidence[1].Target.Cluster = subjects[1].cluster
			if _, ok, err := rule(c); ok || !errors.Is(err, ErrForeignCluster) {
				t.Fatalf("matched=%v err=%v", ok, err)
			}
		})
	}
}

// T15: evidence for another episode, namespace or workload is invalid for
// this case; evidence for another container does not join a diagnosis.
func TestDiagnoseRejectsUnrelatedEvidence(t *testing.T) {
	s := subjects[0]
	for name, edit := range map[string]func(*Observation){
		"prior episode":     func(o *Observation) { o.Target.Episode = Episode{FirstSeen: at(10)} },
		"other namespace":   func(o *Observation) { o.Target.Namespace = "other" },
		"other workload":    func(o *Observation) { o.Target.WorkloadName = "other" },
		"evidence too late": func(o *Observation) { o.EvidenceAt = at(61) },
	} {
		for rule, diagnose := range rules {
			t.Run(name+"/"+rule, func(t *testing.T) {
				c := everyRuleCase(s)
				edit(&c.Evidence[0])
				if _, ok, err := diagnose(c); ok || !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("matched=%v err=%v", ok, err)
				}
			})
		}
	}
	t.Run("init role of another container", func(t *testing.T) {
		r := mustMatch(t, DiagnoseToken, s.newCase(
			obsRequest(s.container("app", RecencyCurrent), 401, tokenDetail("idp", ExpiryNone)),
			obsInit(s.container("seed", RecencyUnknown))))
		if len(r.Findings[0].Support) != 1 || strings.Contains(r.Findings[0].Summary, "Init") {
			t.Errorf("init role attributed across containers: %+v", r.Findings[0])
		}
	})
	t.Run("scheduling of another pod", func(t *testing.T) {
		other := s.scope()
		other.PodName = "other-pod"
		mustNotMatch(t, DiagnoseVolume, s.newCase(obsScheduling(CodeSchedulingFailed, other),
			obsClaim(CodeClaimNotFound, s.pod(), "data", "")))
	})
}

// T16: malformed or duplicate observation IDs and unbounded values are
// rejected without echoing them.
func TestDiagnoseRejectsInvalidEvidence(t *testing.T) {
	s := subjects[0]
	for name, edit := range map[string]func(*Case){
		"duplicate ID":    func(c *Case) { c.Evidence[1].ID = c.Evidence[0].ID },
		"malformed ID":    func(c *Case) { c.Evidence[0].ID = "o 1" },
		"log line value":  func(c *Case) { c.Evidence[0].Detail.Dependency = "secret=s3cr3t value" },
		"query in path":   func(c *Case) { c.Evidence[3].Detail.Path = "/v1/orders?token=s3cr3t" },
		"unknown expiry":  func(c *Case) { c.Evidence[0].Detail.Expiry = "maybe" },
		"missing case ID": func(c *Case) { c.ID = "" },
		"subject run":     func(c *Case) { c.Target.Run.ContainerID = "cid" },
	} {
		for rule, diagnose := range rules {
			t.Run(name+"/"+rule, func(t *testing.T) {
				c := everyRuleCase(s)
				edit(&c)
				_, ok, err := diagnose(c)
				if ok || !errors.Is(err, ErrInvalidInput) || strings.Contains(err.Error(), "s3cr3t") {
					t.Fatalf("matched=%v err=%v", ok, err)
				}
			})
		}
	}
}

// T17: evidence no rule covers yields no diagnosis, not an empty one.
func TestDiagnoseWithoutMatchingRule(t *testing.T) {
	for _, s := range subjects {
		probe := Observation{Code: CodeProbeFailed, Source: SourceKubeletEvent,
			Strength: StrengthObserved, Target: s.container("app", RecencyCurrent), Status: 503}
		c := s.newCase(probe, obsRequest(s.container("app", RecencyCurrent), 500,
			Detail{Operation: "load", Dependency: "db", Outbound: true, Path: "/v1/x"}))
		for name, rule := range rules {
			t.Run(s.cluster+"/"+name, func(t *testing.T) { mustNotMatch(t, rule, c) })
		}
		t.Run(s.cluster+"/empty", func(t *testing.T) {
			for _, rule := range rules {
				mustNotMatch(t, rule, s.newCase())
			}
		})
	}
}

// Rules are deterministic, leave the case unmodified, cite only what they
// use, and share no storage with the case.
func TestDiagnoseIsPure(t *testing.T) {
	for name, rule := range rules {
		t.Run(name, func(t *testing.T) {
			c := everyRuleCase(subjects[1])
			c.Evidence[0].Support = []string{"collected-1"}
			before := everyRuleCase(subjects[1])
			before.Evidence[0].Support = []string{"collected-1"}
			first := mustMatch(t, rule, c)
			second := mustMatch(t, rule, c)
			if !reflect.DeepEqual(first, second) || !reflect.DeepEqual(c, before) {
				t.Fatal("rule is not deterministic or modified its case")
			}
			if len(first.Evidence) >= len(c.Evidence) {
				t.Errorf("result carries uncited evidence: %d of %d", len(first.Evidence), len(c.Evidence))
			}
			for i := range first.Evidence {
				if len(first.Evidence[i].Support) > 0 {
					first.Evidence[i].Support[0] = "changed"
				}
			}
			if c.Evidence[0].Support[0] != "collected-1" {
				t.Error("result shares support storage with the case")
			}
		})
	}
}
