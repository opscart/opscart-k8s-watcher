package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

// An export must hold what the operator reviewed. What the review covers is
// split so that a busy cluster does not block it:
//
//   - the revision covers evidence availability, pairing, coverage and
//     configuration, never runtime health;
//   - with a health filter, health decides which rows are exported, so the
//     health revision covers the health of exactly those rows.

const compareDigestLen = 16

func compareDigest(parts ...any) string {
	body, err := json.Marshal(parts)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:compareDigestLen/2])
}

// compareRevision is the evidence digest followed by the configuration digest,
// so a refusal can say which of the two changed. Times are not covered.
func compareRevision(result *compare.Result, rows []compareRow) string {
	evidence := slices.Clone(result.Evidence)
	for i := range evidence {
		evidence[i].Reference.Since, evidence[i].Target.Since = time.Time{}, time.Time{}
	}
	configured := slices.Clone(rows)
	for i := range configured {
		configured[i].Health, configured[i].RefState, configured[i].TgtState = "", "", ""
	}
	return compareDigest(evidence, result.Reference.NamespaceState, result.Target.NamespaceState) +
		compareDigest(result.Policy, result.Reference, result.Target, configured)
}

// compareHealthRevision covers the health of the filtered rows, on every page.
// It is empty without a health filter. A workload that enters or leaves the
// filtered set changes it; one that stays outside does not.
func compareHealthRevision(filter compareFilter, filtered []compareRow) string {
	if filter.Health == "" {
		return ""
	}
	health := make([][]any, 0, len(filtered))
	for _, r := range filtered {
		health = append(health, []any{r.Kind, r.Name, r.Health, r.RefState, r.TgtState})
	}
	return compareDigest(health)
}

// compareRefusal says why a reviewed result can no longer be exported.
type compareRefusal struct {
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Refresh string `json:"refresh"`
}

// reviewRefusal compares what was reviewed with what would be exported.
func reviewRefusal(q compareQuery, revision, health string) (compareRefusal, bool) {
	switch {
	case len(q.Rev) != len(revision) || q.Rev[:compareDigestLen] != revision[:compareDigestLen]:
		return compareRefusal{Reason: "evidence",
			Message: "Evidence availability changed after this comparison was shown."}, true
	case q.Rev != revision:
		return compareRefusal{Reason: "configuration",
			Message: "Configuration, workload pairing or coverage changed after this comparison was shown."}, true
	case q.HealthRev != health:
		return compareRefusal{Reason: "health",
			Message: "Runtime health changed for workloads covered by your health filter."}, true
	}
	return compareRefusal{}, false
}
