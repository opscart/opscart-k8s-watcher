package investigation

import (
	"strings"
	"time"
)

// Bounds keep one result small enough to store, present and review.
const (
	maxEvidence      = 64
	maxFindings      = 16
	maxActions       = 16
	maxGaps          = 64
	maxRefs          = 32
	maxCodeLength    = 64
	maxTokenLength   = 253
	maxSummaryLength = 512
)

// rejection wraps ErrInvalidInput or ErrForeignCluster with a fixed reason.
// Reasons never echo input.
type rejection struct {
	base   error
	reason string
}

func (e rejection) Error() string { return e.base.Error() + ": " + e.reason }
func (e rejection) Unwrap() error { return e.base }

func invalid(reason string) error { return rejection{ErrInvalidInput, reason} }
func foreign(part string) error   { return rejection{ErrForeignCluster, part} }

// Validate checks the structural guarantees of a result. It returns an error
// wrapping ErrForeignCluster when any part names another cluster, and one
// wrapping ErrInvalidInput for any other violation:
//
//   - IDs are well formed and unique across evidence and findings, and every
//     reference resolves inside this result.
//   - Every target is in the result's cluster and namespace and agrees with
//     the subject, and a finding or recommendation cites only evidence and
//     findings whose targets agree with its own: same pod, container, run and
//     recency wherever both name one.
//   - A finding claims no more strength than its weakest cited observation,
//     and only simulated evidence yields a simulated finding.
//   - A supported outcome needs findings, completed execution and no
//     conflicting or unverified-cause gap; a partial outcome needs findings
//     and a gap or interruption; insufficient evidence names a gap or
//     interruption. A remediation never accompanies insufficient evidence.
//
// It does not judge whether a summary is true or a code is apt. It does not
// modify r.
func (r Result) Validate() error {
	if err := r.validHeader(); err != nil {
		return err
	}
	if len(r.Findings) > maxFindings || len(r.Recommendations) > maxActions ||
		len(r.Gaps) > maxGaps {
		return invalid("result exceeds bounds")
	}
	evidence, err := r.indexEvidence()
	if err != nil {
		return err
	}
	findings := make(map[string]Finding, len(r.Findings))
	for _, f := range r.Findings {
		_, taken := evidence[f.ID]
		if _, dup := findings[f.ID]; dup || taken {
			return invalid("duplicate finding ID")
		}
		if err := r.validFinding(f, evidence); err != nil {
			return err
		}
		findings[f.ID] = f
	}
	for _, a := range r.Recommendations {
		if err := r.validRecommendation(a, evidence, findings); err != nil {
			return err
		}
	}
	if !validGaps(r.Gaps, evidence) {
		return invalid("result gap")
	}
	return r.validOutcome()
}

// validHeader checks the identity and evidence bounds shared by a Result and
// the Case it was diagnosed from.
func (r Result) validHeader() error {
	t := r.Target
	switch {
	case !validID(r.ID) || t.Cluster == "" || t.Namespace == "" || r.AssessedAt.IsZero():
		return invalid("result identity incomplete")
	case t.Run != (Run{}) || t.Recency != RecencyUnknown:
		return invalid("result target names a run")
	case !validEpisode(t.Episode, r.AssessedAt) || r.CapturedAt.After(r.AssessedAt):
		return invalid("result episode or snapshot time")
	case len(r.Evidence) > maxEvidence:
		return invalid("result exceeds bounds")
	}
	return nil
}

// indexEvidence validates each observation and indexes it by its unique ID.
func (r Result) indexEvidence() (map[string]Observation, error) {
	evidence := make(map[string]Observation, len(r.Evidence))
	for _, o := range r.Evidence {
		if err := r.validObservation(o); err != nil {
			return nil, err
		}
		if _, dup := evidence[o.ID]; dup {
			return nil, invalid("duplicate evidence ID")
		}
		evidence[o.ID] = o
	}
	return evidence, nil
}

func (r Result) validObservation(o Observation) error {
	switch {
	case !validID(o.ID) || !validCode(string(o.Code)) || !validSource(o.Source) ||
		!validStrength(o.Strength):
		return invalid("evidence fields")
	case !validTimes(r.AssessedAt, o.EvidenceAt, o.CollectedAt):
		return invalid("evidence time")
	case (o.Status != 0 && (o.Status < 100 || o.Status > 599)) || o.Interval < 0:
		return invalid("evidence value")
	case len(o.Support) > maxRefs || !allValidIDs(o.Support) || !o.Detail.valid():
		return invalid("evidence detail")
	}
	return r.within(o.Target)
}

func (r Result) validFinding(f Finding, evidence map[string]Observation) error {
	switch {
	case !validID(f.ID) || !validCode(string(f.Code)) || !validSummary(f.Summary) ||
		(f.Basis != BasisDirect && f.Basis != BasisInferred) || !validStrength(f.Strength):
		return invalid("finding fields")
	case !validCertainty(f):
		return invalid("finding certainty contradicts its limits")
	case !validGaps(f.Limits, evidence):
		return invalid("finding limit")
	}
	if err := r.within(f.Target); err != nil {
		return err
	}
	support, ok := resolve(f.Support, evidence)
	if !ok || len(support) == 0 {
		return invalid("finding support unresolved")
	}
	for _, o := range support {
		if !agree(f.Target, o.Target) {
			return invalid("finding cites unrelated evidence")
		}
	}
	if !supportedStrength(f.Strength, support) {
		return invalid("finding strength exceeds its evidence")
	}
	return nil
}

func (r Result) validRecommendation(a Recommendation, evidence map[string]Observation,
	findings map[string]Finding) error {
	switch {
	case !validActionKind(a.Kind) || !validCode(string(a.Code)) || !validSummary(a.Summary):
		return invalid("recommendation fields")
	case !validGaps(a.Limits, evidence):
		return invalid("recommendation limit")
	case !a.Command.valid(a.Target):
		return invalid("recommendation command")
	}
	if err := r.within(a.Target); err != nil {
		return err
	}
	support, ok := resolve(a.Support, evidence)
	cited, found := resolve(a.Findings, findings)
	switch {
	case !ok || !found:
		return invalid("recommendation reference unresolved")
	case len(support)+len(cited) == 0:
		return invalid("recommendation cites nothing")
	case a.Kind != ActionNextCheck && len(cited) == 0:
		return invalid("remediation or verification without a finding")
	case a.Kind == ActionRemediation && r.Outcome == OutcomeInsufficient:
		return invalid("remediation without a diagnosis")
	}
	for _, o := range support {
		if !agree(a.Target, o.Target) {
			return invalid("recommendation cites unrelated evidence")
		}
	}
	for _, f := range cited {
		if !agree(a.Target, f.Target) {
			return invalid("recommendation cites unrelated finding")
		}
	}
	return nil
}

// validOutcome keeps diagnostic certainty consistent with findings, gaps and
// execution, so that an empty or interrupted result cannot read as confirmed.
func (r Result) validOutcome() error {
	if !validStop(r.Stop) {
		return invalid("stop reason")
	}
	stopped := interrupted(r.Stop)
	switch r.Outcome {
	case OutcomeSupported:
		if len(r.Findings) == 0 || stopped || r.hasGap(GapConflict) || r.hasGap(GapCauseUnverified) {
			return invalid("supported outcome without complete, consistent findings")
		}
	case OutcomePartial:
		if len(r.Findings) == 0 || (!stopped && !r.limited()) {
			return invalid("partial outcome without findings and a limitation")
		}
	case OutcomeInsufficient:
		if len(r.Gaps) == 0 && !stopped {
			return invalid("insufficient outcome without a gap")
		}
	default:
		return invalid("outcome")
	}
	return nil
}

// within binds a part's target to the result: same cluster and namespace,
// agreement with the subject, and the episode rules that bind collected
// evidence (bindEpisode).
func (r Result) within(t Target) error {
	switch {
	case t.Cluster == "":
		return invalid("target cluster unknown")
	case t.Cluster != r.Target.Cluster:
		return foreign("target")
	case t.Namespace != r.Target.Namespace:
		return invalid("target in another namespace")
	case !validEpisode(t.Episode, r.AssessedAt) || t.Run.Restarts < 0 ||
		t.Run.StartedAt.After(r.AssessedAt) || !validRecency(t.Recency):
		return invalid("target fields")
	case !agree(r.Target, t):
		return invalid("target outside the investigated subject")
	}
	if _, ok := bindEpisode(r.Target.Episode, t.Episode); !ok {
		return invalid("target episode not the investigated episode")
	}
	return nil
}

// agree reports whether two targets can describe the same subject: every
// identity field that both name is equal. A pod-scoped target agrees with any
// container of that pod, and a container-scoped target with any of its runs.
func agree(a, b Target) bool {
	same := func(x, y string) bool { return x == "" || y == "" || x == y }
	return same(a.Cluster, b.Cluster) && same(a.Namespace, b.Namespace) &&
		same(a.Workload, b.Workload) && same(a.WorkloadKind, b.WorkloadKind) &&
		same(a.WorkloadName, b.WorkloadName) && same(a.WorkloadUID, b.WorkloadUID) &&
		same(a.PodUID, b.PodUID) && same(a.PodName, b.PodName) &&
		same(a.Container, b.Container) && same(a.Run.ContainerID, b.Run.ContainerID) &&
		same(string(a.Recency), string(b.Recency)) &&
		(a.Run.StartedAt.IsZero() || b.Run.StartedAt.IsZero() || a.Run.StartedAt.Equal(b.Run.StartedAt)) &&
		(!a.Episode.Known() || !b.Episode.Known() ||
			(a.Episode.FirstSeen.Equal(b.Episode.FirstSeen) && a.Episode.Reopens == b.Episode.Reopens))
}

// supportedStrength applies "no stronger than the weakest premise". Observed
// outranks reported, which outranks correlated and documented. Simulated
// ranks lowest and is never claimed without simulated support.
func supportedStrength(s Strength, support []Observation) bool {
	weakest, simulated := strengthRank(StrengthObserved), false
	for _, o := range support {
		weakest = min(weakest, strengthRank(o.Strength))
		simulated = simulated || o.Strength == StrengthSimulated
	}
	return strengthRank(s) <= weakest && (s != StrengthSimulated || simulated)
}

func strengthRank(s Strength) int {
	switch s {
	case StrengthObserved:
		return 3
	case StrengthReported:
		return 2
	case StrengthCorrelated, StrengthDocumented:
		return 1
	}
	return 0
}

// hasGap reports a gap code anywhere in the result.
func (r Result) hasGap(code GapCode) bool {
	return r.gaps(func(g Gap) bool { return g.Code == code })
}

// limited reports any recorded gap or limit.
func (r Result) limited() bool { return r.gaps(func(Gap) bool { return true }) }

func (r Result) gaps(match func(Gap) bool) bool {
	lists := [][]Gap{r.Gaps}
	for _, f := range r.Findings {
		lists = append(lists, f.Limits)
	}
	for _, a := range r.Recommendations {
		lists = append(lists, a.Limits)
	}
	for _, list := range lists {
		for _, g := range list {
			if match(g) {
				return true
			}
		}
	}
	return false
}

// resolve returns the cited items in citation order. Unknown or repeated IDs
// fail, so a citation can never reach outside the result.
func resolve[T any](ids []string, index map[string]T) ([]T, bool) {
	if len(ids) > maxRefs {
		return nil, false
	}
	out := make([]T, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		v, ok := index[id]
		if !ok || seen[id] {
			return nil, false
		}
		seen[id] = true
		out = append(out, v)
	}
	return out, true
}

func validGaps(gaps []Gap, evidence map[string]Observation) bool {
	for _, g := range gaps {
		if !validCode(string(g.Code)) {
			return false
		}
		if _, ok := resolve(g.Support, evidence); !ok {
			return false
		}
	}
	return true
}

func (d Detail) valid() bool {
	p, q := d.Probe, d.Resources
	for _, v := range []string{d.Reason, d.Exception, d.File, d.Key, d.Host, d.Path,
		d.Resource.Kind, d.Resource.Name, d.Operation, d.Dependency, d.Method, d.Image,
		p.Kind, p.Handler, p.Port, q.CPURequest, q.CPULimit, q.MemoryRequest, q.MemoryLimit} {
		if !validToken(v) {
			return false
		}
	}
	switch {
	case strings.ContainsAny(d.Host, "/@?#"):
		return false // a host carries no user, path or query
	case d.Path != "" && (d.Path[0] != '/' || strings.ContainsAny(d.Path, "?#")):
		return false // a query string may carry credentials
	case d.Line < 0 || (d.Line > 0 && d.File == ""):
		return false
	case d.Signal < 0 || d.Count < 0 || p.InitialDelay < 0 || p.Period < 0 || p.Timeout < 0 ||
		p.Threshold < 0:
		return false
	case !d.ExitCodeKnown && d.ExitCode != 0:
		return false
	case (d.Resource.Kind == "") != (d.Resource.Name == ""):
		return false
	case d.Expiry != ExpiryNone && d.Expiry != ExpiryReported && d.Expiry != ExpirySimulated:
		return false
	}
	return d.Failure.valid() && d.Message.valid()
}

// validToken accepts one short value of printable ASCII without spaces, which
// covers Kubernetes names and reasons, type names, paths and hosts. Empty is
// unknown.
func validToken(v string) bool {
	if len(v) > maxTokenLength {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] > '~' {
			return false
		}
	}
	return true
}

// validCode accepts snake_case codes such as the package's own constants.
func validCode(c string) bool {
	if c == "" || len(c) > maxCodeLength {
		return false
	}
	for _, r := range c {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

// validSummary accepts one line of bounded, valid UTF-8 presentation text.
func validSummary(s string) bool {
	if strings.TrimSpace(s) == "" || len(s) > maxSummaryLength ||
		strings.ToValidUTF8(s, "") != s {
		return false
	}
	return !strings.ContainsFunc(s, lineBreaking)
}

// lineBreaking reports control characters and Unicode line separators.
func lineBreaking(r rune) bool {
	return r < ' ' || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029
}

func validTimes(now, at, collected time.Time) bool {
	return !at.After(now) && !collected.After(now) &&
		(collected.IsZero() || !at.After(collected))
}

func allValidIDs(ids []string) bool {
	for _, id := range ids {
		if !validID(id) {
			return false
		}
	}
	return true
}

func validSource(s Source) bool {
	switch s {
	case SourcePodStatus, SourceKubeletEvent, SourceContainerLog, SourceRunbook,
		SourceDerived, SourceClusterEvent, SourceResource, SourceConfig:
		return true
	}
	return false
}

func validStrength(s Strength) bool {
	switch s {
	case StrengthObserved, StrengthReported, StrengthSimulated, StrengthDocumented,
		StrengthCorrelated:
		return true
	}
	return false
}

func validActionKind(k ActionKind) bool {
	return k == ActionNextCheck || k == ActionRemediation || k == ActionVerification
}

func validRecency(r Recency) bool {
	return r == RecencyUnknown || r == RecencyCurrent || r == RecencyPrevious
}

func validStop(s StopReason) bool {
	switch s {
	case StopProposed, StopAmbiguous, StopNotRunning, StopNoSupport, StopComplete:
		return true
	}
	return interrupted(s)
}

// interrupted reports a stop before the investigation's selected steps ran.
func interrupted(s StopReason) bool {
	switch s {
	case StopStale, StopBudget, StopCanceled, StopDeadline:
		return true
	}
	return false
}
