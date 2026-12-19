package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// This file collects the scheduling and storage constraints that keep a pool
// from being simulated. Equivalent problems are grouped while they are
// collected, and only counts and a bounded set of examples are kept, so the
// retained evidence does not grow with the number of affected Pods. Analyzer
// consumers render these structured fields; they never parse messages.

const (
	// nodeOptimizationConstraintExampleLimit bounds the examples kept per
	// group.
	nodeOptimizationConstraintExampleLimit = 5
	// nodeOptimizationConstraintGroupLimit bounds the groups retained per pool.
	nodeOptimizationConstraintGroupLimit = 20
	// nodeOptimizationConstraintTrackedGroupLimit bounds the distinct groups
	// tracked while collecting. Groups beyond it are counted, not kept.
	nodeOptimizationConstraintTrackedGroupLimit = 256
	// nodeOptimizationConstraintTextLimit bounds every retained text field.
	nodeOptimizationConstraintTextLimit = 320
)

// Constraint categories.
const (
	NodeOptimizationConstraintStorage    = "storage"
	NodeOptimizationConstraintScheduling = "scheduling"
)

// NodeOptimizationConstraintEvidence is the grouped, bounded record of the
// constraints that prevented a pool's simulation.
type NodeOptimizationConstraintEvidence struct {
	// AffectedPodCount counts distinct Pods with an unmodeled constraint;
	// ClaimCount and VolumeCount count the distinct PVCs and PVs they name.
	AffectedPodCount int
	ClaimCount       int
	VolumeCount      int
	Groups           []NodeOptimizationConstraintGroup
	// OmittedGroupCount groups, covering OmittedGroupPodCount Pods, were
	// counted but not retained. UntrackedPodCount Pods fell in groups beyond
	// the tracking bound, whose number is not known. Truncated is true when
	// any group or example was omitted.
	OmittedGroupCount    int
	OmittedGroupPodCount int
	UntrackedPodCount    int
	Truncated            bool
}

// NodeOptimizationConstraintGroup is one equivalence class: Pods that share a
// reason code, constraint, storage source and access mode.
type NodeOptimizationConstraintGroup struct {
	Category string
	// Code is the stable reason code of the constraint; BlockerCode is the
	// recommendation-level code it is reported under.
	Code        string
	BlockerCode string
	// Constraint is a Pod-independent description of the problem.
	Constraint string
	// StorageSource is the PV source or CSI driver; AccessMode the access
	// modes involved. Both are empty for non-storage constraints.
	StorageSource       string
	AccessMode          string
	PodCount            int
	ClaimCount          int
	VolumeCount         int
	Examples            []NodeOptimizationConstraintExample
	OmittedExampleCount int
	Truncated           bool
}

// NodeOptimizationConstraintExample is one affected Pod. Claim and Volume are
// object names only; no source attribute, handle, secret or mount option is
// ever recorded.
type NodeOptimizationConstraintExample struct {
	Pod    string
	Claim  string
	Volume string
	Detail string
}

// nodeOptimizationConstraintIssue is one Pod's constraint as a check reports
// it. constraint must not name the Pod, so equivalent Pods group together;
// detail may name objects and is kept only in bounded examples.
type nodeOptimizationConstraintIssue struct {
	category   string
	code       string
	constraint string
	source     string
	accessMode string
	claim      string
	volume     string
	detail     string
}

func schedulingConstraintIssue(code, constraint string) *nodeOptimizationConstraintIssue {
	return &nodeOptimizationConstraintIssue{category: NodeOptimizationConstraintScheduling, code: code, constraint: constraint}
}

func storageConstraintIssue(code, constraint string) *nodeOptimizationConstraintIssue {
	return &nodeOptimizationConstraintIssue{category: NodeOptimizationConstraintStorage, code: code, constraint: constraint}
}

func (issue *nodeOptimizationConstraintIssue) withClaim(claim string) *nodeOptimizationConstraintIssue {
	issue.claim = claim
	return issue
}

func (issue *nodeOptimizationConstraintIssue) withVolume(volume string) *nodeOptimizationConstraintIssue {
	issue.volume = volume
	return issue
}

func (issue *nodeOptimizationConstraintIssue) withSource(source, accessMode string) *nodeOptimizationConstraintIssue {
	issue.source, issue.accessMode = source, accessMode
	return issue
}

func (issue *nodeOptimizationConstraintIssue) withDetail(detail string) *nodeOptimizationConstraintIssue {
	issue.detail = detail
	return issue
}

// message is the issue as one line, for diagnostics that predate grouping.
func (issue *nodeOptimizationConstraintIssue) message() string {
	if issue.detail == "" {
		return issue.constraint
	}
	return issue.constraint + ": " + issue.detail
}

type nodeOptimizationConstraintGroupKey struct {
	category, code, constraint, source, accessMode string
}

func (key nodeOptimizationConstraintGroupKey) less(other nodeOptimizationConstraintGroupKey) bool {
	if key.category != other.category {
		return key.category < other.category
	}
	if key.code != other.code {
		return key.code < other.code
	}
	if key.constraint != other.constraint {
		return key.constraint < other.constraint
	}
	if key.source != other.source {
		return key.source < other.source
	}
	return key.accessMode < other.accessMode
}

type nodeOptimizationConstraintGroupState struct {
	pods     int
	claims   map[string]struct{}
	volumes  map[string]struct{}
	examples []NodeOptimizationConstraintExample
}

// nodeOptimizationConstraintCollector groups one pool's issues. Each Pod is
// added at most once. The claim and volume sets are transient: they exist
// only to count distinct objects and are dropped by evidence().
//
// Tracking keeps the nodeOptimizationConstraintTrackedGroupLimit smallest
// group keys. A key at or above the current eviction threshold is only
// counted, so the tracked set and every tracked count are the same for any
// input order.
type nodeOptimizationConstraintCollector struct {
	groups    map[nodeOptimizationConstraintGroupKey]*nodeOptimizationConstraintGroupState
	threshold *nodeOptimizationConstraintGroupKey
	pods      int
	untracked int
	claims    map[string]struct{}
	volumes   map[string]struct{}
}

func newNodeOptimizationConstraintCollector() *nodeOptimizationConstraintCollector {
	return &nodeOptimizationConstraintCollector{
		groups:  make(map[nodeOptimizationConstraintGroupKey]*nodeOptimizationConstraintGroupState),
		claims:  make(map[string]struct{}),
		volumes: make(map[string]struct{}),
	}
}

func (collector *nodeOptimizationConstraintCollector) empty() bool {
	return collector == nil || collector.pods == 0
}

func (collector *nodeOptimizationConstraintCollector) podCount() int {
	if collector == nil {
		return 0
	}
	return collector.pods
}

func (collector *nodeOptimizationConstraintCollector) add(pod string, issue *nodeOptimizationConstraintIssue) {
	collector.pods++
	if issue.claim != "" {
		collector.claims[issue.claim] = struct{}{}
	}
	if issue.volume != "" {
		collector.volumes[issue.volume] = struct{}{}
	}
	key := nodeOptimizationConstraintGroupKey{
		category:   issue.category,
		code:       issue.code,
		constraint: boundedConstraintText(issue.constraint),
		source:     boundedConstraintText(issue.source),
		accessMode: issue.accessMode,
	}
	if collector.threshold != nil && !key.less(*collector.threshold) {
		collector.untracked++
		return
	}
	state := collector.groups[key]
	if state == nil {
		state = &nodeOptimizationConstraintGroupState{claims: make(map[string]struct{}), volumes: make(map[string]struct{})}
		collector.groups[key] = state
		if len(collector.groups) > nodeOptimizationConstraintTrackedGroupLimit {
			collector.evictLargestGroup()
			if collector.groups[key] == nil {
				collector.untracked++
				return
			}
		}
	}
	state.pods++
	if issue.claim != "" {
		state.claims[issue.claim] = struct{}{}
	}
	if issue.volume != "" {
		state.volumes[issue.volume] = struct{}{}
	}
	state.addExample(NodeOptimizationConstraintExample{
		Pod:    pod,
		Claim:  issue.claim,
		Volume: issue.volume,
		Detail: boundedConstraintText(issue.detail),
	})
}

func (collector *nodeOptimizationConstraintCollector) evictLargestGroup() {
	var largest *nodeOptimizationConstraintGroupKey
	for key := range collector.groups {
		if largest == nil || largest.less(key) {
			copied := key
			largest = &copied
		}
	}
	collector.untracked += collector.groups[*largest].pods
	delete(collector.groups, *largest)
	collector.threshold = largest
}

// addExample keeps the smallest examples by Pod, then claim, so the retained
// examples do not depend on the order Pods arrive in.
func (state *nodeOptimizationConstraintGroupState) addExample(example NodeOptimizationConstraintExample) {
	index := sort.Search(len(state.examples), func(i int) bool {
		return !constraintExampleLess(state.examples[i], example)
	})
	if index >= nodeOptimizationConstraintExampleLimit {
		return
	}
	state.examples = append(state.examples, NodeOptimizationConstraintExample{})
	copy(state.examples[index+1:], state.examples[index:])
	state.examples[index] = example
	if len(state.examples) > nodeOptimizationConstraintExampleLimit {
		state.examples = state.examples[:nodeOptimizationConstraintExampleLimit]
	}
}

func constraintExampleLess(a, b NodeOptimizationConstraintExample) bool {
	if a.Pod != b.Pod {
		return a.Pod < b.Pod
	}
	if a.Claim != b.Claim {
		return a.Claim < b.Claim
	}
	if a.Volume != b.Volume {
		return a.Volume < b.Volume
	}
	return a.Detail < b.Detail
}

// evidence returns the retained, bounded view. Groups are ordered by Pod
// count, largest first, then by key.
func (collector *nodeOptimizationConstraintCollector) evidence() NodeOptimizationConstraintEvidence {
	if collector.empty() {
		return NodeOptimizationConstraintEvidence{}
	}
	keys := make([]nodeOptimizationConstraintGroupKey, 0, len(collector.groups))
	for key := range collector.groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left, right := collector.groups[keys[i]], collector.groups[keys[j]]
		if left.pods != right.pods {
			return left.pods > right.pods
		}
		return keys[i].less(keys[j])
	})
	result := NodeOptimizationConstraintEvidence{
		AffectedPodCount:  collector.pods,
		ClaimCount:        len(collector.claims),
		VolumeCount:       len(collector.volumes),
		UntrackedPodCount: collector.untracked,
	}
	for i, key := range keys {
		state := collector.groups[key]
		if i >= nodeOptimizationConstraintGroupLimit {
			result.OmittedGroupCount++
			result.OmittedGroupPodCount += state.pods
			continue
		}
		group := NodeOptimizationConstraintGroup{
			Category:      key.category,
			Code:          key.code,
			BlockerCode:   nodeOptimizationConstraintBlockerCode(key),
			Constraint:    key.constraint,
			StorageSource: key.source,
			AccessMode:    key.accessMode,
			PodCount:      state.pods,
			ClaimCount:    len(state.claims),
			VolumeCount:   len(state.volumes),
			Examples:      append([]NodeOptimizationConstraintExample(nil), state.examples...),
		}
		group.OmittedExampleCount = state.pods - len(group.Examples)
		group.Truncated = group.OmittedExampleCount > 0
		result.Truncated = result.Truncated || group.Truncated
		result.Groups = append(result.Groups, group)
	}
	result.Truncated = result.Truncated || result.OmittedGroupCount > 0 || result.UntrackedPodCount > 0
	return result
}

// nodeOptimizationConstraintBlockerCode maps a group to the recommendation
// reason code its pool is reported under. Storage groups are always
// pvc_storage_mobility_unproven; others keep the established classification.
func nodeOptimizationConstraintBlockerCode(key nodeOptimizationConstraintGroupKey) string {
	if key.category == NodeOptimizationConstraintStorage {
		return "pvc_storage_mobility_unproven"
	}
	code := recommendationEvidenceReasonCode(key.constraint)
	if code == "pvc_storage_mobility_unproven" {
		// A scheduling constraint that mentions storage is still reported as
		// unsupported scheduling, not storage mobility.
		return "unsupported_hard_scheduling_constraint"
	}
	return code
}

// poolWarnings summarizes the collected issues as one bounded warning per
// blocker code, counting every tracked group, retained or not. The
// parenthesized code is the stable classification of the warning.
func (collector *nodeOptimizationConstraintCollector) poolWarnings(pool string) []string {
	pods := make(map[string]int)
	for key, state := range collector.groups {
		pods[nodeOptimizationConstraintBlockerCode(key)] += state.pods
	}
	if collector.untracked > 0 {
		pods["incomplete_or_unsupported_evidence"] += collector.untracked
	}
	codes := sortedStringIntMapKeys(pods)
	warnings := make([]string, 0, len(codes))
	for _, code := range codes {
		warnings = append(warnings, fmt.Sprintf(
			"pool %s skipped because %d Pods use %s that the simulation does not model or lacks evidence for (%s)",
			pool, pods[code], nodeOptimizationConstraintCodeNoun(code), code,
		))
	}
	return warnings
}

func nodeOptimizationConstraintCodeNoun(code string) string {
	if code == "pvc_storage_mobility_unproven" {
		return "storage constraints"
	}
	return "scheduling constraints"
}

func boundedConstraintText(text string) string {
	if len(text) <= nodeOptimizationConstraintTextLimit {
		return text
	}
	cut := nodeOptimizationConstraintTextLimit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return strings.TrimSpace(text[:cut]) + "…"
}
