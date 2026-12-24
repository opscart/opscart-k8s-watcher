package aianalysis

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Formats of the evidence the dashboard's investigation collector and excerpt
// sanitizer produce. They are parsed here, at the provider evidence boundary;
// what the parsed evidence means is decided in pkg/investigation. The excerpt
// writes a recognized credential expiry as logsignal.SecretExpiredDetail.
const (
	targetConfigSummary  = "Target container configuration"
	targetRuntimeSummary = "Target container runtime observation"
	pvcLookupSummary     = "Referenced persistent volume claim"
	schedulingSummary    = "Pod scheduling"
)

var (
	deployedRoutePattern = regexp.MustCompile(`\b(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(/[A-Za-z0-9._~/-]*[A-Za-z0-9_~-]|/)`)
	sentenceBoundary     = regexp.MustCompile(`[.;]\s|\n`)
)

// localCase is the provider-independent evidence derived from one request.
// number maps each observation to the request evidence item it came from, so
// local citations translate to the numbering the provider saw.
type localCase struct {
	investigation.Case
	number map[string]int
	counts map[int]int
}

// newLocalCase derives structured observations from the request evidence.
// The local rules diagnose namespaced pod evidence, so a request without a
// namespace yields no case.
func newLocalCase(req AnalysisRequest, now time.Time) (localCase, bool) {
	if req.Namespace == "" {
		return localCase{}, false
	}
	lc := localCase{Case: investigation.Case{ID: "provider-review", AssessedAt: now,
		Target: investigation.Target{Cluster: req.Cluster, Namespace: req.Namespace,
			WorkloadKind: req.ResourceKind, WorkloadName: req.ResourceName}},
		number: map[string]int{}, counts: map[int]int{}}
	for i, item := range req.Evidence {
		n := i + 1
		if item.Type == EvidenceLogExcerpt {
			lc.addRequests(n, item.Details)
		}
		if item.Summary == pvcLookupSummary {
			lc.addClaimLookup(n, detailFields(item.Details))
		}
		if item.Type == EvidenceEvent && strings.Contains(item.Details, "reason=FailedScheduling") {
			lc.add(n, investigation.Observation{Code: investigation.CodeSchedulingFailed,
				Source: investigation.SourceClusterEvent, Strength: investigation.StrengthObserved,
				Target: lc.scope(), Detail: investigation.Detail{Reason: "FailedScheduling"}})
		}
		if item.Summary == schedulingSummary && strings.Contains(item.Details, "scheduled=false") {
			lc.add(n, investigation.Observation{Code: investigation.CodePodUnscheduled,
				Source: investigation.SourcePodStatus, Strength: investigation.StrengthObserved,
				Target: lc.scope()})
		}
		if config := detailFields(item.Details); item.Summary == targetConfigSummary &&
			config["container"] != "" && config["role"] == "init" {
			t := lc.scope()
			t.Container = config["container"]
			lc.add(n, investigation.Observation{Code: investigation.CodeInitContainer,
				Source: investigation.SourceConfig, Strength: investigation.StrengthObserved, Target: t})
		}
	}
	// Configuration is read for the dependencies the application reported.
	for i, item := range req.Evidence {
		if item.Type == EvidenceConfiguration {
			lc.addRoutes(i+1, item.Details, req.ResourceKind, req.ResourceName)
		}
	}
	return lc, true
}

func (lc *localCase) scope() investigation.Target {
	return investigation.Target{Cluster: lc.Target.Cluster, Namespace: lc.Target.Namespace}
}

// add records an observation derived from request evidence item n.
func (lc *localCase) add(n int, o investigation.Observation) {
	lc.counts[n]++
	o.ID = "e" + strconv.Itoa(n) + "." + strconv.Itoa(lc.counts[n])
	o.Support = []string{"e" + strconv.Itoa(n)}
	lc.number[o.ID] = n
	lc.Evidence = append(lc.Evidence, o)
}

// addRequests reads the sanitized excerpt: a container and run header, then
// one key=value line per failed request the application reported.
func (lc *localCase) addRequests(n int, details string) {
	header, body, _ := strings.Cut(details, "\n")
	identity := detailFields(header)
	t := lc.scope()
	t.Container = identity["container"]
	switch identity["run"] {
	case "current":
		t.Recency = investigation.RecencyCurrent
	case "previous":
		t.Recency = investigation.RecencyPrevious
	}
	for _, line := range strings.Split(body, "\n") {
		fields := map[string]string{}
		for _, part := range strings.Fields(line) {
			if key, value, cut := strings.Cut(part, "="); cut {
				fields[key] = value
			}
		}
		status, err := strconv.Atoi(fields["status"])
		if err != nil || status < 400 || status > 599 {
			continue
		}
		d := investigation.Detail{Operation: fields["operation"], Dependency: fields["dependency"],
			Method: fields["method"], Outbound: fields["direction"] == "outbound"}
		if strings.HasPrefix(fields["route"], "/") {
			d.Path = fields["route"]
		}
		switch {
		case strings.Contains(line, logsignal.SecretExpiredDetail):
			d.Expiry = investigation.ExpiryReported
		case strings.Contains(line, logsignal.SimulatedExpiryDetail):
			d.Expiry = investigation.ExpirySimulated
		}
		lc.add(n, investigation.Observation{Code: investigation.CodeRequestFailed,
			Source: investigation.SourceContainerLog, Strength: investigation.StrengthReported,
			Target: t, Status: status, Detail: d})
	}
}

// addClaimLookup reads one per-claim lookup; a failed lookup names its cause.
func (lc *localCase) addClaimLookup(n int, fields map[string]string) {
	claim := fields["claim"]
	if claim == "" {
		return
	}
	t := lc.scope()
	t.PodName = fields["pod"]
	o := investigation.Observation{Code: investigation.CodeClaimFound,
		Source: investigation.SourceResource, Strength: investigation.StrengthObserved, Target: t,
		Detail: investigation.Detail{Resource: investigation.Ref{Kind: "PersistentVolumeClaim", Name: claim}}}
	switch cause := fields["source_unavailable"]; cause {
	case "":
	case "not_found":
		o.Code = investigation.CodeClaimNotFound
	default:
		o.Code, o.Detail.Reason = investigation.CodeClaimLookupFailed, cause
	}
	lc.add(n, o)
}

// addRoutes reads routes from configuration text that names a dependency the
// application reported calling, and the operation when it reported one. The
// text establishes the subject workload as owner only when one sentence names
// it together with ownership. Log text is never configuration.
func (lc *localCase) addRoutes(n int, details, kind, caller string) {
	lower := strings.ToLower(details)
	owned := namesOwner(lower, caller)
	seen := map[[2]string]bool{}
	for _, o := range lc.Evidence {
		d := o.Detail
		key := [2]string{d.Dependency, d.Operation}
		if o.Code != investigation.CodeRequestFailed || !d.Outbound || d.Dependency == "" || seen[key] {
			continue
		}
		seen[key] = true
		if !strings.Contains(lower, strings.ToLower(d.Dependency)) ||
			(d.Operation != "" && !strings.Contains(lower, strings.ToLower(d.Operation))) {
			continue
		}
		t := lc.scope()
		if owned {
			t.WorkloadKind, t.WorkloadName = kind, caller
		}
		for _, m := range deployedRoutePattern.FindAllStringSubmatch(details, -1) {
			lc.add(n, investigation.Observation{Code: investigation.CodeRouteDeclared,
				Source: investigation.SourceConfig, Strength: investigation.StrengthDocumented, Target: t,
				Detail: investigation.Detail{Dependency: d.Dependency, Operation: d.Operation,
					Method: m[1], Path: m[2]}})
		}
	}
}

// namesOwner requires one sentence that names the caller together with ownership.
func namesOwner(lowerDetails, caller string) bool {
	if caller == "" {
		return false
	}
	caller = strings.ToLower(caller)
	for _, sentence := range sentenceBoundary.Split(lowerDetails, -1) {
		if strings.Contains(sentence, caller) && strings.Contains(sentence, " own") {
			return true
		}
	}
	return false
}

func detailFields(details string) map[string]string {
	fields := map[string]string{}
	for _, part := range strings.Split(details, ";") {
		if key, value, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			fields[key] = value
		}
	}
	return fields
}

// numbers translates local citations to request evidence numbers, in order.
func (lc localCase) numbers(ids []string) []int {
	var out []int
	for _, id := range ids {
		out = withEvidenceID(out, lc.number[id])
	}
	return out
}

// adopt replaces the model's decision with a local next check: the result's
// finding, next check and verification, cited in the provider's numbering.
func (lc localCase) adopt(r investigation.Result, d *incidentDecision) {
	f := r.Findings[0]
	next, _ := recommendation(r, investigation.ActionNextCheck)
	verify, _ := recommendation(r, investigation.ActionVerification)
	d.ActionKind = "next_check"
	d.Finding, d.FindingSources = f.Summary, lc.numbers(f.Support)
	d.Action, d.ActionSources = next.Summary, lc.numbers(next.Support)
	d.Verify = verify.Summary
}

func recommendation(r investigation.Result, kind investigation.ActionKind) (investigation.Recommendation, bool) {
	for _, a := range r.Recommendations {
		if a.Kind == kind {
			return a, true
		}
	}
	return investigation.Recommendation{}, false
}

func observation(r investigation.Result, code investigation.Code) investigation.Observation {
	for _, o := range r.Evidence {
		if o.Code == code {
			return o
		}
	}
	return investigation.Observation{}
}
