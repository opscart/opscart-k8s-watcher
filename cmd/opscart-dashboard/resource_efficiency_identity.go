package main

// Resource identity and export-selection validation.
//
// WasteAudit retains no Kubernetes UIDs, so a resource's identity is derived
// from cluster, kind, namespace and name — never from its inventory position.
// A resource deleted and recreated under the same name keeps that identity,
// so each selection token also carries an evidence version: a signature of
// the resource's findings and the age it was reported with. The server
// re-checks both against the current scan and rejects the whole selection
// when any resource is missing, changed or appears recreated. A recreation
// with identical findings whose creation falls inside the one-day age
// granularity cannot be detected without UID evidence.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxReviewSelection bounds one export request; a cluster with more flagged
// resources is exported through filters instead of explicit selection.
const maxReviewSelection = 5000

var selectionTokenPattern = regexp.MustCompile(`^(r[0-9a-f]{20})\.([0-9a-f]{8})\.(\d{1,6})$`)

func reviewResourceID(cluster, kind, namespace, name string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{cluster, kind, namespace, name}, "\x00")))
	return "r" + hex.EncodeToString(sum[:10])
}

// reviewFindingSignature expects findings in their canonical order
// (sortReviewFindings), so detector order cannot change the signature.
func reviewFindingSignature(r reviewResource) string {
	h := sha256.New()
	if r.Kind == "PersistentVolumeClaim" {
		fmt.Fprintf(h, "%t/%d\x00", r.CapacityKnown, r.CapacityBytes)
	}
	for _, f := range r.Findings {
		_, _ = io.WriteString(h, f.Category+"\x00"+f.Subtype+"\x01")
	}
	return hex.EncodeToString(h.Sum(nil)[:4])
}

func reviewSelectionToken(r reviewResource) string {
	return r.ID + "." + reviewFindingSignature(r) + "." + strconv.Itoa(r.evidenceAgeDays)
}

// reviewEvidenceToken identifies the scan a page was rendered from; "0" when
// the scan time is unknown.
func reviewEvidenceToken(scannedAt time.Time) string {
	if scannedAt.IsZero() {
		return "0"
	}
	return strconv.FormatInt(scannedAt.Unix(), 10)
}

// sameEvidenceAge reports whether two age observations can describe the same
// object. Each scan's implied anchor (scan time minus whole days of age) lies
// within one day after the object's real creation or completion time, so
// observations of one object always fall within a day of each other.
func sameEvidenceAge(selectedAt time.Time, selectedAge int, current time.Time, currentAge int) bool {
	if selectedAt.IsZero() || current.IsZero() {
		return selectedAge == currentAge
	}
	day := 24 * time.Hour
	gap := selectedAt.Add(-time.Duration(selectedAge) * day).Sub(current.Add(-time.Duration(currentAge) * day))
	if gap < 0 {
		gap = -gap
	}
	return gap < day
}

type selectionIssue struct {
	ID       string `json:"id"`
	Resource string `json:"resource,omitempty"`
	Reason   string `json:"reason"`
}

type selectionError struct {
	Status  int              `json:"-"`
	Code    string           `json:"error"`
	Message string           `json:"message"`
	Issues  []selectionIssue `json:"issues,omitempty"`
}

func (e *selectionError) Error() string { return e.Message }

const selectionReload = "Reload the page to review the current evidence, then select resources again."

// resolveSelection returns every selected resource in inventory order, or an
// error when any token cannot be honoured exactly. It never returns a partial
// selection.
func resolveSelection(m reviewModel, tokens []string, evidence string) ([]reviewResource, *selectionError) {
	if len(tokens) > maxReviewSelection {
		return nil, &selectionError{Status: http.StatusRequestEntityTooLarge, Code: "selection_too_large",
			Message: fmt.Sprintf("%d resources were selected; at most %d can be exported by selection. "+
				"Use filters to export larger sets.", len(tokens), maxReviewSelection)}
	}
	selectedAt, ok := parseEvidenceToken(evidence)
	if !ok {
		return nil, &selectionError{Status: http.StatusBadRequest, Code: "selection_invalid",
			Message: "The selection does not identify the scan it was made from. " + selectionReload}
	}
	byID := map[string][]int{}
	for i, r := range m.Resources {
		byID[r.ID] = append(byID[r.ID], i)
	}
	var issues []selectionIssue
	var picked []int
	malformed := false
	seen := map[string]string{}
	for _, raw := range tokens {
		parts := selectionTokenPattern.FindStringSubmatch(raw)
		if parts == nil {
			malformed = true
			issues = append(issues, selectionIssue{ID: truncateRunes(raw, 64), Reason: "not a valid resource identifier"})
			continue
		}
		id, signature := parts[1], parts[2]
		age, _ := strconv.Atoi(parts[3])
		if previous, dup := seen[id]; dup {
			if previous != raw {
				issues = append(issues, selectionIssue{ID: id, Reason: "selected more than once with different evidence versions"})
			}
			continue
		}
		seen[id] = raw
		positions := byID[id]
		if len(positions) != 1 {
			reason := "not present in this cluster's current evidence (removed, renamed or selected in another cluster)"
			if len(positions) > 1 {
				reason = "identity is ambiguous in the current evidence"
			}
			issues = append(issues, selectionIssue{ID: id, Reason: reason})
			continue
		}
		r := m.Resources[positions[0]]
		label := r.Kind + " " + reviewQualifiedName(r)
		switch {
		case reviewFindingSignature(r) != signature:
			issues = append(issues, selectionIssue{ID: id, Resource: label, Reason: "findings changed since it was selected"})
		case !sameEvidenceAge(selectedAt, age, m.ScannedAt, r.evidenceAgeDays):
			issues = append(issues, selectionIssue{ID: id, Resource: label, Reason: "reported age changed; the resource may have been recreated"})
		default:
			picked = append(picked, positions[0])
		}
	}
	if len(issues) > 0 {
		if malformed {
			return nil, &selectionError{Status: http.StatusBadRequest, Code: "selection_invalid", Issues: issues,
				Message: "The selection contains invalid resource identifiers. " + selectionReload}
		}
		return nil, &selectionError{Status: http.StatusConflict, Code: "selection_changed", Issues: issues,
			Message: fmt.Sprintf("%d of %d selected %s no longer %s the current evidence for cluster %s. %s",
				len(issues), len(tokens), reviewPlural(len(tokens), "resource", "resources"),
				reviewPlural(len(issues), "matches", "match"), m.Cluster, selectionReload)}
	}
	sort.Ints(picked)
	out := make([]reviewResource, len(picked))
	for i, pos := range picked {
		out[i] = m.Resources[pos]
	}
	return out, nil
}

func parseEvidenceToken(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return time.Time{}, false
	}
	if n == 0 {
		return time.Time{}, true
	}
	return time.Unix(n, 0).UTC(), true
}

func reviewQualifiedName(r reviewResource) string {
	if r.Namespace == "" {
		return r.Name
	}
	return r.Namespace + "/" + r.Name
}

func truncateRunes(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}

func reviewPlural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
