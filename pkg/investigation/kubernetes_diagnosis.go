package investigation

import "slices"

// Family is a Kubernetes failure mechanism the diagnostic rules recognize.
type Family string

const (
	FamilyScheduling    Family = "scheduling"
	FamilyImage         Family = "image"
	FamilyConfiguration Family = "configuration"
	FamilyMemory        Family = "memory"
	FamilyTermination   Family = "termination"
	FamilyProbe         Family = "probe"
)

// families run in this order, which is also the order of equally ranked
// findings: a pod that cannot be scheduled, pulled or configured has no run
// whose termination or probes could explain it.
var families = []Family{FamilyScheduling, FamilyImage, FamilyConfiguration, FamilyMemory,
	FamilyTermination, FamilyProbe}

// DiagnoseKubernetes interprets the Kubernetes evidence in a Case with every
// diagnostic family and returns one Result. Findings are ordered by priority:
// failure mechanisms of the relevant execution first, then supporting
// observations, then explicitly historical ones; within a rank, by family
// order and then collection order. Restart counts never rank a finding.
// Evidence about a pod without a current status is excluded and recorded as
// a replaced pod. It returns matched false when no family applies; when
// failure evidence exists but supports no finding, the Result is
// evidence_insufficient with the gaps and next checks that apply. It reads
// no cluster, log, setting or provider. See Case for the contract.
func DiagnoseKubernetes(c Case) (Result, bool, error) { return diagnoseFamilies(c, families...) }

// DiagnoseTermination applies the container termination and restart family.
func DiagnoseTermination(c Case) (Result, bool, error) {
	return diagnoseFamilies(c, FamilyTermination)
}

// DiagnoseProbe applies the liveness, readiness and startup probe family.
func DiagnoseProbe(c Case) (Result, bool, error) { return diagnoseFamilies(c, FamilyProbe) }

// DiagnoseMemory applies the OOM, SIGKILL, node pressure and eviction family.
func DiagnoseMemory(c Case) (Result, bool, error) { return diagnoseFamilies(c, FamilyMemory) }

// DiagnoseImagePull applies the image retrieval family.
func DiagnoseImagePull(c Case) (Result, bool, error) { return diagnoseFamilies(c, FamilyImage) }

// DiagnoseScheduling applies the scheduling and storage family, which
// includes DiagnoseVolume.
func DiagnoseScheduling(c Case) (Result, bool, error) {
	return diagnoseFamilies(c, FamilyScheduling)
}

// DiagnoseConfiguration applies the configuration and initialization family.
func DiagnoseConfiguration(c Case) (Result, bool, error) {
	return diagnoseFamilies(c, FamilyConfiguration)
}

// tier is a finding's priority within one investigation.
type tier int

const (
	tierMechanism  tier = iota // a failure mechanism of the relevant execution
	tierSupporting             // a consequence of, or context for, a mechanism
	tierHistorical             // an earlier execution, or no longer current
)

// lead orders a finding first within its tier.
type draftFinding struct {
	Finding
	family Family
	tier   tier
	lead   bool
}

// draftAction cites findings by their index in diagnosis.findings until IDs
// are assigned.
type draftAction struct {
	Recommendation
	findings []int
}

// diagnosis accumulates what the families conclude about one Case.
type diagnosis struct {
	c        Case
	view     kubeView
	family   Family
	findings []draftFinding
	actions  []draftAction
	gaps     []Gap
}

func diagnoseFamilies(c Case, selected ...Family) (Result, bool, error) {
	d, err := runFamilies(c, selected...)
	if err != nil || d.empty() {
		return Result{}, false, err
	}
	r, _, err := d.assemble()
	if err != nil {
		return Result{}, false, err
	}
	return r, true, nil
}

// runFamilies validates c and applies the selected families, in family
// order, to a new diagnosis.
func runFamilies(c Case, selected ...Family) (*diagnosis, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	d := &diagnosis{c: c, view: newKubeView(c)}
	rules := map[Family]func(*diagnosis) error{
		FamilyScheduling: (*diagnosis).scheduling, FamilyImage: (*diagnosis).image,
		FamilyConfiguration: (*diagnosis).configuration, FamilyMemory: (*diagnosis).memory,
		FamilyTermination: (*diagnosis).termination, FamilyProbe: (*diagnosis).probe,
	}
	for _, f := range families {
		if slices.Contains(selected, f) {
			d.family = f
			if err := rules[f](d); err != nil {
				return nil, err
			}
		}
	}
	d.family = ""
	return d, nil
}

// empty reports a diagnosis with nothing to conclude.
func (d *diagnosis) empty() bool { return len(d.findings) == 0 && len(d.actions) == 0 }

// find records a finding of the running family and returns its index.
func (d *diagnosis) find(t tier, f Finding) int {
	d.findings = append(d.findings, draftFinding{Finding: f, family: d.family, tier: t})
	return len(d.findings) - 1
}

// act records a recommendation citing findings by index.
func (d *diagnosis) act(a Recommendation, findings ...int) {
	d.actions = append(d.actions, draftAction{Recommendation: a, findings: findings})
}

func (d *diagnosis) gap(g Gap) {
	for _, x := range d.gaps {
		if x.Code == g.Code && slices.Equal(x.Support, g.Support) {
			return
		}
	}
	d.gaps = append(d.gaps, g)
}

// assemble orders findings by tier, assigns IDs F1, F2, ... in that order,
// keeps the most important within the Result bounds, and orders
// recommendations next check, remediation, verification by the first finding
// each cites. Identical recommendations merge. Evidence about a replaced pod
// is recorded as a gap. It returns the ID assigned to each kept draft
// finding, by its index in d.findings.
func (d *diagnosis) assemble() (Result, map[int]string, error) {
	if len(d.view.replaced) > 0 {
		d.gap(gap(GapReplacedPod, d.view.replaced...))
	}
	order := make([]int, len(d.findings))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := d.findings[a], d.findings[b]
		if x.tier != y.tier {
			return int(x.tier - y.tier)
		}
		switch {
		case x.lead && !y.lead:
			return -1
		case y.lead && !x.lead:
			return 1
		}
		return 0
	})
	if len(order) > maxFindings {
		order = order[:maxFindings]
		d.gap(Gap{Code: GapBounded})
	}
	id := map[int]string{}
	rank := map[int]int{}
	findings := make([]Finding, 0, len(order))
	for pos, i := range order {
		f := d.findings[i].Finding
		f.ID = "F" + itoa(pos+1)
		id[i], rank[i] = f.ID, pos
		findings = append(findings, f)
	}
	type placed struct {
		Recommendation
		first int
	}
	var actions []placed
	for _, a := range d.actions {
		r := a.Recommendation
		r.Findings = nil
		first := len(findings)
		for _, i := range a.findings {
			if fid, kept := id[i]; kept && !slices.Contains(r.Findings, fid) {
				r.Findings = append(r.Findings, fid)
				first = min(first, rank[i])
			}
		}
		if len(r.Findings) == 0 && (r.Kind != ActionNextCheck || len(a.findings) > 0) {
			continue // its findings were omitted
		}
		if j := slices.IndexFunc(actions, func(x placed) bool { return sameAction(x.Recommendation, r) }); j >= 0 {
			actions[j].Findings = mergeIDs(actions[j].Findings, r.Findings)
			actions[j].Support = mergeIDs(actions[j].Support, r.Support)
			continue
		}
		actions = append(actions, placed{r, first})
	}
	slices.SortStableFunc(actions, func(a, b placed) int {
		if c := kindRank(a.Kind) - kindRank(b.Kind); c != 0 {
			return c
		}
		return a.first - b.first
	})
	recs := make([]Recommendation, 0, min(len(actions), maxActions))
	for _, a := range actions[:min(len(actions), maxActions)] {
		recs = append(recs, a.Recommendation)
	}
	r, _, err := d.c.conclude(outcomeOf(findings, recs, d.gaps), findings, recs, d.gaps)
	return r, id, err
}

func sameAction(a, b Recommendation) bool {
	return a.Kind == b.Kind && a.Code == b.Code && a.Summary == b.Summary && a.Target == b.Target && a.Command == b.Command
}

func mergeIDs(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}

func kindRank(k ActionKind) int {
	switch k {
	case ActionNextCheck:
		return 0
	case ActionRemediation:
		return 1
	}
	return 2
}

// outcomeOf is supported only when every finding stands without a limit
// other than unknown intended configuration; any other limit or gap makes
// it partial, and no finding is insufficient evidence.
func outcomeOf(findings []Finding, actions []Recommendation, gaps []Gap) Outcome {
	if len(findings) == 0 {
		return OutcomeInsufficient
	}
	lists := [][]Gap{gaps}
	for _, f := range findings {
		lists = append(lists, f.Limits)
	}
	for _, a := range actions {
		lists = append(lists, a.Limits)
	}
	for _, list := range lists {
		for _, g := range list {
			if g.Code != GapConfigUnknown && g.Code != GapReplacedPod {
				return OutcomePartial
			}
		}
	}
	return OutcomeSupported
}

// FindingFamily names the family that emits a finding code.
func FindingFamily(code FindingCode) (Family, bool) {
	switch code {
	case FindingExitNonZero, FindingExitsSuccessfully, FindingSignalTermination, FindingStartFailed,
		FindingTerminatedUnknown, FindingRestartBackoff:
		return FamilyTermination, true
	case FindingLivenessFailing, FindingReadinessFailing, FindingStartupFailing,
		FindingProbeEarlier, FindingProbeRestart:
		return FamilyProbe, true
	case FindingOOMKilled, FindingSigkill, FindingNodeMemoryPressure, FindingEvicted:
		return FamilyMemory, true
	case FindingImagePull, FindingImageInvalid:
		return FamilyImage, true
	case FindingUnschedulable, FindingVolumeMount, FindingVolumeAttach, FindingClaimNotFound,
		FindingClaimUnknown:
		return FamilyScheduling, true
	case FindingConfigMissing, FindingConfigError, FindingCreateError, FindingWaitingOnInit:
		return FamilyConfiguration, true
	}
	return "", false
}
