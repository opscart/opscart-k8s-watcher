package investigation

import (
	"slices"
	"strings"
	"testing"
)

// podFixture builds Kubernetes observations for one pod incarnation of a
// subject. Every family test runs against each subject, so no rule can depend
// on fixture names. Times are seconds relative to t0; the case assesses at 60.
type podFixture struct {
	s   subjectFixture
	uid string
}

func pods() []podFixture {
	var out []podFixture
	for _, s := range subjects {
		out = append(out, podFixture{s: s, uid: "uid-" + s.workload})
	}
	return out
}

func (f podFixture) name() string { return f.s.cluster + "/" + f.s.workload }

func (f podFixture) pod() Target {
	t := f.s.pod()
	t.PodUID = f.uid
	return t
}

func (f podFixture) ctr(name string, r Recency) Target {
	t := f.pod()
	t.Container, t.Recency = name, r
	return t
}

func (f podFixture) newCase(obs ...Observation) Case { return f.s.newCase(obs...) }

func status(code Code, t Target) Observation {
	return Observation{Code: code, Source: SourcePodStatus, Strength: StrengthObserved, Target: t,
		CollectedAt: at(45)}
}

func (f podFixture) waiting(name, reason string, restarts int) Observation {
	t := f.ctr(name, RecencyCurrent)
	t.Run = Run{Restarts: restarts, RestartsKnown: true}
	o := status(CodeContainerWaiting, t)
	o.Detail.Reason = reason
	return o
}

// run is a container run from start to end, in seconds.
func (f podFixture) ended(name string, r Recency, reason string, exit, start, end int) Observation {
	t := f.ctr(name, r)
	t.Run = Run{ContainerID: "cid-" + name + "-" + itoa(start+1000), StartedAt: at(start)}
	o := status(CodeContainerTerminated, t)
	o.EvidenceAt = at(end)
	o.Detail = Detail{Reason: reason, ExitCode: exit, ExitCodeKnown: true}
	return o
}

func (f podFixture) running(name string, ready bool, start, restarts int) Observation {
	t := f.ctr(name, RecencyCurrent)
	t.Run = Run{ContainerID: "cid-" + name + "-now", StartedAt: at(start), Restarts: restarts, RestartsKnown: true}
	code := CodeRunningUnready
	if ready {
		code = CodeRunningReady
	}
	return status(code, t)
}

func config(code Code, t Target, d Detail) Observation {
	return Observation{Code: code, Source: SourceConfig, Strength: StrengthObserved, Target: t,
		CollectedAt: at(45), Detail: d}
}

func (f podFixture) spec(name, image string, r ResourceDetail) Observation {
	return config(CodeContainerSpec, f.ctr(name, RecencyUnknown), Detail{Image: image, Resources: r})
}

func (f podFixture) role(name string) Observation {
	return config(CodeInitContainer, f.ctr(name, RecencyUnknown), Detail{})
}

func (f podFixture) policy(p string) Observation {
	return config(CodeRestartPolicy, f.pod(), Detail{Reason: p})
}

func (f podFixture) httpProbe(name, kind, path, port string, threshold int) Observation {
	return config(CodeProbeConfigured, f.ctr(name, RecencyUnknown), Detail{Path: path,
		Probe: ProbeDetail{Kind: kind, Handler: HandlerHTTP, Port: port, Period: 10, Timeout: 1, Threshold: threshold}})
}

func event(code Code, src Source, t Target, when int, d Detail) Observation {
	return Observation{Code: code, Source: src, Strength: StrengthObserved, Target: t,
		EvidenceAt: at(when), CollectedAt: at(50), Detail: d}
}

var probeCodes = map[string]Code{ProbeLiveness: CodeLivenessFailed, ProbeReadiness: CodeProbeFailed,
	ProbeStartup: CodeStartupFailed}

func (f podFixture) probeFailed(name, kind string, status, count, when int) Observation {
	o := event(probeCodes[kind], SourceKubeletEvent, f.ctr(name, RecencyUnknown), when, Detail{Count: count})
	o.Status = status
	return o
}

func (f podFixture) probeOutput(name, kind, reason string, when int) Observation {
	return event(probeCodes[kind], SourceKubeletEvent, f.ctr(name, RecencyUnknown), when,
		Detail{Reason: reason, Count: 3})
}

func (f podFixture) kill(name, kind string, when int) Observation {
	return event(CodeProbeRestart, SourceKubeletEvent, f.ctr(name, RecencyUnknown), when,
		Detail{Probe: ProbeDetail{Kind: kind}})
}

func (f podFixture) pull(name, reason, image, host string, when int) Observation {
	return event(CodeImagePullFailed, SourceKubeletEvent, f.ctr(name, RecencyUnknown), when,
		Detail{Reason: reason, Image: image, Host: host, Count: 4})
}

func (f podFixture) pullSecret(name string) Observation {
	return config(CodePullSecretReferenced, f.pod(), Detail{Resource: Ref{Kind: "Secret", Name: name}})
}

func (f podFixture) missing(name, kind, object, key string) Observation {
	d := Detail{Resource: Ref{Kind: kind, Name: object}}
	if key != "" {
		d.Key, d.Reason = key, ConfigKeyMissing
	}
	return status(CodeConfigMissing, f.ctr(name, RecencyCurrent)).withDetail(d)
}

func (o Observation) withDetail(d Detail) Observation {
	o.Detail = d
	return o
}

func (f podFixture) unscheduled() Observation {
	return status(CodePodUnscheduled, f.pod()).withDetail(Detail{Reason: "Unschedulable"})
}

func (f podFixture) failedScheduling(when int) Observation {
	return event(CodeSchedulingFailed, SourceClusterEvent, f.pod(), when, Detail{Reason: "FailedScheduling"})
}

func (f podFixture) blocker(reason, key string, nodes int) Observation {
	return event(CodeSchedulingBlocker, SourceClusterEvent, f.pod(), 30, Detail{Reason: reason, Key: key, Count: nodes})
}

func (f podFixture) claim(code Code, claim, reason string) Observation {
	o := obsClaim(code, f.pod(), claim, reason)
	o.CollectedAt = at(45)
	return o
}

func (f podFixture) volume(reason string, when int) Observation {
	return event(CodeVolumeFailed, SourceKubeletEvent, f.pod(), when, Detail{Reason: reason, Count: 5})
}

func (f podFixture) eventsFailed(cause string) Observation {
	return Observation{Code: CodeEventLookupFailed, Source: SourceResource, Strength: StrengthObserved,
		Target: f.pod(), CollectedAt: at(45), Detail: Detail{Reason: cause}}
}

func findingCodes(r Result) []FindingCode {
	var out []FindingCode
	for _, f := range r.Findings {
		out = append(out, f.Code)
	}
	return out
}

func actionCodes(r Result) []ActionCode {
	var out []ActionCode
	for _, a := range r.Recommendations {
		out = append(out, a.Code)
	}
	return out
}

func finding(t *testing.T, r Result, code FindingCode) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Code == code {
			return f
		}
	}
	t.Fatalf("no finding %s in %v", code, findingCodes(r))
	return Finding{}
}

func recommendationFor(t *testing.T, r Result, code ActionCode) Recommendation {
	t.Helper()
	for _, a := range r.Recommendations {
		if a.Code == code {
			return a
		}
	}
	t.Fatalf("no recommendation %s in %v", code, actionCodes(r))
	return Recommendation{}
}

// unsupportedActions are recommendations no Kubernetes rule may make
// without evidence that supports them.
var unsupportedActions = []string{"increase", "rotate", "restart the", "recreate", "delete",
	"/healthz", "/health ", "/ready", "kubectl rollout", "failure threshold to", "secret value"}

// assertNoUnsupported fails when any summary carries unsupported advice or
// the codes are among those the scenario forbids.
func assertNoUnsupported(t *testing.T, r Result, forbidden ...ActionCode) {
	t.Helper()
	for _, a := range r.Recommendations {
		lower := strings.ToLower(a.Summary)
		for _, bad := range unsupportedActions {
			if strings.Contains(lower, bad) {
				t.Errorf("%s recommends %q: %s", a.Code, bad, a.Summary)
			}
		}
		if slices.Contains(forbidden, a.Code) {
			t.Errorf("unsupported recommendation %s: %s", a.Code, a.Summary)
		}
	}
	for _, f := range r.Findings {
		if strings.Contains(strings.ToLower(f.Summary), "caused by") {
			t.Errorf("finding %s claims a cause: %s", f.Code, f.Summary)
		}
	}
}

func hasLimitCode(f Finding, code GapCode) bool { return hasLimit(f.Limits, code) }

func resultText(r Result) string {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(f.Summary + "\n")
	}
	for _, a := range r.Recommendations {
		b.WriteString(a.Summary + "\n")
	}
	return b.String()
}
