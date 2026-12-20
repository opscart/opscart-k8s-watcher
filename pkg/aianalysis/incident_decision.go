package aianalysis

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Assign the same evidence IDs shown in the dashboard before calling the model.
func encodeAnalysisInput(req AnalysisRequest) ([]byte, error) {
	if !req.IncidentInvestigation {
		return json.Marshal(req)
	}
	type numberedEvidence struct {
		ID int `json:"id"`
		EvidenceItem
	}
	items := make([]numberedEvidence, len(req.Evidence))
	for i, e := range req.Evidence {
		items[i] = numberedEvidence{i + 1, e}
	}
	return json.Marshal(struct {
		AnalysisRequest
		Evidence []numberedEvidence `json:"evidence"`
	}{req, items})
}

func incidentDecisionSchema(total int) map[string]any {
	ids := make([]int, total)
	for i := range ids {
		ids[i] = i + 1
	}
	sources := map[string]any{"type": "array", "description": "One or more distinct evidence IDs directly supporting this field.", "items": map[string]any{"type": "integer", "enum": ids}}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"finding":         map[string]any{"type": "string", "description": "Lead with the specific failed operation and target. Maximum 420 UTF-8 bytes."},
			"finding_sources": sources,
			"action":          map[string]any{"type": "string", "description": "One action aimed at the most specific observed failure. Maximum 220 UTF-8 bytes."},
			"action_sources":  sources,
			"verify":          map[string]any{"type": "string", "description": "Observable success criterion. Maximum 210 UTF-8 bytes."},
			"action_kind":     map[string]any{"type": "string", "enum": []string{"next_check", "remediation"}},
			"confidence":      map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}},
		},
		"required": []string{"finding", "finding_sources", "action_kind", "action", "action_sources", "verify", "confidence"},
	}
}

// Bind model references to this request's evidence numbering before displaying
// the decision. An in-range reference is attribution, not proof of causality.
func decisionReferences(field string, ids []int, total int) (string, error) {
	if len(ids) == 0 || len(ids) > maxEvidenceUsedItems {
		return "", invalidDecision(field, "expected 1 to 10 evidence IDs")
	}
	parts := make([]string, 0, len(ids))
	seen := map[int]bool{}
	for _, id := range ids {
		if id < 1 || id > total {
			return "", invalidDecision(field, "unknown evidence ID")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		parts = append(parts, strconv.Itoa(id))
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

// DecisionValidationError contains only locally defined field names and reasons.
type DecisionValidationError struct{ field, reason string }

func (e *DecisionValidationError) Error() string {
	return fmt.Sprintf("%s: %s: %s", errInvalidStructuredResponse, e.field, e.reason)
}
func (e *DecisionValidationError) Unwrap() error { return errInvalidStructuredResponse }
func invalidDecision(field, reason string) error { return &DecisionValidationError{field, reason} }

// reviewLocally applies the local diagnoses after the provider's shape, kind
// and references are accepted. Later reviews take precedence: route, then
// volume, then token. Evidence a local rule cannot accept rejects the
// decision rather than leaving it unreviewed.
func reviewLocally(req AnalysisRequest, d *incidentDecision) error {
	lc, ok := newLocalCase(req, time.Now().UTC())
	if !ok {
		return nil
	}
	if reviewRouteDecision(lc, req, d) != nil || reviewVolumeDecision(lc, d) != nil ||
		reviewTokenDecision(lc, d) != nil {
		return invalidDecision("evidence", "local diagnosis rejected the request evidence")
	}
	return nil
}

type incidentDecision struct {
	Finding        string     `json:"finding"`
	FindingSources []int      `json:"finding_sources"`
	ActionKind     string     `json:"action_kind"`
	Action         string     `json:"action"`
	ActionSources  []int      `json:"action_sources"`
	Verify         string     `json:"verify"`
	Confidence     Confidence `json:"confidence"`
}

func decodeIncidentDecision(raw string, req AnalysisRequest) (*AnalysisResponse, error) {
	total := len(req.Evidence)
	var d incidentDecision
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return nil, invalidDecision("response", "invalid JSON shape")
	}
	if d.ActionKind != "next_check" && d.ActionKind != "remediation" {
		return nil, invalidDecision("action_kind", "unrecognized decision type")
	}
	if _, err := decisionReferences("finding_sources", d.FindingSources, total); err != nil {
		return nil, err
	}
	if _, err := decisionReferences("action_sources", d.ActionSources, total); err != nil {
		return nil, err
	}
	if err := reviewLocally(req, &d); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		name, value string
		max         int
	}{{"finding", d.Finding, 420}, {"action", d.Action, 220}, {"verify", d.Verify, 210}} {
		if !validResponseText(f.value, f.max) {
			return nil, invalidDecision(f.name, fmt.Sprintf("expected nonempty text up to %d bytes", f.max))
		}
	}
	if d.Confidence != ConfidenceLow && d.Confidence != ConfidenceMedium && d.Confidence != ConfidenceHigh {
		return nil, invalidDecision("confidence", "unrecognized confidence level")
	}
	findingRefs, err := decisionReferences("finding_sources", d.FindingSources, total)
	if err != nil {
		return nil, err
	}
	actionRefs, err := decisionReferences("action_sources", d.ActionSources, total)
	if err != nil {
		return nil, err
	}
	r := &AnalysisResponse{
		Summary:         d.Finding + " " + findingRefs,
		ActionKind:      d.ActionKind,
		Confidence:      d.Confidence,
		Recommendations: []Recommendation{{Action: d.Action + " " + actionRefs, Rationale: d.Verify}},
		LikelyCauses:    []LikelyCause{},
		MissingEvidence: []string{},
		EvidenceUsed:    []string{findingRefs, actionRefs},
	}
	if ValidateResponse(r) != nil {
		return nil, invalidDecision("response", "assembled result exceeds display contract")
	}
	return r, nil
}
