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

// Incident decision text limits. incidentDecisionSchema states them to the
// model and decodeIncidentDecision enforces them. The instructions ask for
// short sentences well inside them: a limit is a bound, not a target, and
// leaves room for a specific check that names a file, route or resource, or
// is written in a language that needs several bytes per character.
const (
	maxDecisionFindingBytes = 600
	maxDecisionActionBytes  = 400
	maxDecisionVerifyBytes  = 400

	// maxDecisionUnresolvedBytes fits one entry of MissingEvidence. A longer
	// or missing statement is dropped, not an error: it is context.
	maxDecisionUnresolvedBytes = maxEvidenceReferenceBytes
)

// The schema uses only keywords every supported provider accepts in strict
// mode (type, enum, description, required, additionalProperties), so limits
// are stated in descriptions and enforced here.
func incidentDecisionSchema(total int) map[string]any {
	ids := make([]int, total)
	for i := range ids {
		ids[i] = i + 1
	}
	sources := map[string]any{"type": "array", "description": fmt.Sprintf("1 to %d distinct evidence IDs directly supporting this field.", maxEvidenceUsedItems), "items": map[string]any{"type": "integer", "enum": ids}}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"finding":         map[string]any{"type": "string", "description": withLimit("Lead with the specific failed operation and target.", maxDecisionFindingBytes)},
			"finding_sources": sources,
			"action":          map[string]any{"type": "string", "description": withLimit("One action aimed at the most specific observed failure.", maxDecisionActionBytes)},
			"action_sources":  sources,
			"verify":          map[string]any{"type": "string", "description": withLimit("Observable success criterion.", maxDecisionVerifyBytes)},
			"unresolved":      map[string]any{"type": "string", "description": withLimit("The most important fact the evidence leaves open.", maxDecisionUnresolvedBytes)},
			"action_kind":     map[string]any{"type": "string", "enum": []string{"next_check", "remediation"}},
			"confidence":      map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}},
		},
		"required": []string{"finding", "finding_sources", "action_kind", "action", "action_sources", "verify", "unresolved", "confidence"},
	}
}

// Bind model references to this request's evidence numbering before displaying
// the decision. An in-range reference is attribution, not proof of causality.
func decisionReferences(field string, ids []int, total int) (string, error) {
	if len(ids) == 0 {
		return "", invalidDecision(field, reasonNoSources)
	}
	if len(ids) > maxEvidenceUsedItems {
		return "", invalidDecision(field, reasonManySources)
	}
	parts := make([]string, 0, len(ids))
	seen := map[int]bool{}
	for _, id := range ids {
		if id < 1 || id > total {
			return "", invalidDecision(field, reasonUnknownID)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		parts = append(parts, strconv.Itoa(id))
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

// reviewLocally applies the local diagnoses after the provider's shape, kind
// and references are accepted. Later reviews take precedence: route, then
// volume, then token. Evidence a local rule cannot accept rejects the
// decision rather than leaving it unreviewed.
//
// established reports that a diagnosis supports the change the decision then
// proposes.
func reviewLocally(req AnalysisRequest, d *incidentDecision) (established bool, err error) {
	lc, ok := newLocalCase(req, time.Now().UTC())
	if !ok {
		return false, nil
	}
	if reviewRouteDecision(lc, req, d) != nil || reviewVolumeDecision(lc, d) != nil ||
		reviewTokenDecision(lc, d) != nil {
		return false, localFailure("evidence", reasonEvidence)
	}
	return establishedChange(lc, *d), nil
}

type incidentDecision struct {
	Finding        string     `json:"finding"`
	FindingSources []int      `json:"finding_sources"`
	ActionKind     string     `json:"action_kind"`
	Action         string     `json:"action"`
	ActionSources  []int      `json:"action_sources"`
	Verify         string     `json:"verify"`
	Unresolved     string     `json:"unresolved"`
	Confidence     Confidence `json:"confidence"`
}

// decodeDecision reads the provider's decision and which text fields it
// supplied: an omitted or null field decodes as empty but is reported missing.
func decodeDecision(raw string) (incidentDecision, map[string]bool, error) {
	var d incidentDecision
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, nil, shapeError(err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return d, nil, invalidDecision("response", reasonTrailing)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil {
		return d, nil, invalidDecision("response", reasonJSON)
	}
	present := map[string]bool{}
	for name, value := range fields {
		present[name] = string(value) != "null"
	}
	return d, present, nil
}

func decodeIncidentDecision(raw string, req AnalysisRequest) (*AnalysisResponse, error) {
	total := len(req.Evidence)
	d, present, err := decodeDecision(raw)
	if err != nil {
		return nil, err
	}
	if d.ActionKind != "next_check" && d.ActionKind != "remediation" {
		return nil, invalidDecision("action_kind", reasonKind)
	}
	if _, err := decisionReferences("finding_sources", d.FindingSources, total); err != nil {
		return nil, err
	}
	if _, err := decisionReferences("action_sources", d.ActionSources, total); err != nil {
		return nil, err
	}
	provided := d
	established, err := reviewLocally(req, &d)
	if err != nil {
		return nil, err
	}
	// Text the local review replaced is OpsCart's, and so is its failure.
	for _, f := range []struct {
		name, value, provided string
		max                   int
	}{
		{"finding", d.Finding, provided.Finding, maxDecisionFindingBytes},
		{"action", d.Action, provided.Action, maxDecisionActionBytes},
		{"verify", d.Verify, provided.Verify, maxDecisionVerifyBytes},
	} {
		if err := checkText(f.name, f.value, f.max, present[f.name], f.value != f.provided); err != nil {
			return nil, err
		}
	}
	if d.Confidence != ConfidenceLow && d.Confidence != ConfidenceMedium && d.Confidence != ConfidenceHigh {
		return nil, invalidDecision("confidence", reasonConfidence)
	}
	open, err := reviewSafety(req, provided, &d, established)
	if err != nil {
		return nil, err
	}
	if len(d.Finding) > maxDecisionFindingBytes+len(simulatedNote) {
		return nil, localFailure("finding", reasonDisplay)
	}
	findingRefs, err := decisionReferences("finding_sources", d.FindingSources, total)
	if err != nil {
		return nil, localFailure("finding_sources", reasonDisplay)
	}
	actionRefs, err := decisionReferences("action_sources", d.ActionSources, total)
	if err != nil {
		return nil, localFailure("action_sources", reasonDisplay)
	}
	r := &AnalysisResponse{
		Summary:         d.Finding + " " + findingRefs,
		ActionKind:      d.ActionKind,
		Confidence:      d.Confidence,
		Recommendations: []Recommendation{{Action: d.Action + " " + actionRefs, Rationale: d.Verify}},
		LikelyCauses:    []LikelyCause{},
		MissingEvidence: append([]string{}, open...),
		EvidenceUsed:    []string{findingRefs, actionRefs},
	}
	if ValidateResponse(r) != nil {
		return nil, localFailure("response", reasonDisplay)
	}
	return r, nil
}
