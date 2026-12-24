package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/diageval"
	"github.com/opscart/opscart-k8s-watcher/pkg/diageval/secondopinion"
)

// The comparison of the local diagnosis (L) with AI answers: saved ones of
// earlier versions (A, B) and those to the synthetic shared-context request
// (C, pkg/diageval/secondopinion). Loopback only; no provider is called.
//
//	OPSCART_OPINION_OUT=<dir>  TestSecondOpinionPrepare writes the version C bodies there
//	OPSCART_OPINION_RUN=<dir>  TestSecondOpinionReplay reads saved answers there
//	OPSCART_OPINION_CONTEXT=<dir>  the bodies those answers belong to

// opinionCase is one incident with everything a comparison needs.
type opinionCase struct {
	in         diageval.Incident
	observed   diageval.Observed
	production aianalysis.AnalysisRequest // what production would send
	sent       string                     // its exact body
	projection secondopinion.Projection
	hasContext bool
}

func newOpinionCase(t *testing.T, in diageval.Incident) opinionCase {
	t.Helper()
	o, local := observeDiagnosis(t, in)
	c := opinionCase{in: in, observed: o, sent: o.Outbound[strings.LastIndexByte(o.Outbound, '\n')+1:]}
	c.production = sentRequest(t, c.sent)
	shared, ok := secondopinion.NewContext(local)
	c.hasContext = ok
	c.projection = secondopinion.Project(c.production, shared)
	return c
}

// sentRequest reads the analysis request out of a provider request body.
func sentRequest(t *testing.T, sent string) aianalysis.AnalysisRequest {
	t.Helper()
	var body struct{ Input string }
	if err := json.Unmarshal([]byte(sent), &body); err != nil {
		t.Fatalf("no request was sent: %v", err)
	}
	var in struct {
		aianalysis.AnalysisRequest
		Evidence []aianalysis.EvidenceItem `json:"evidence"`
	}
	if err := json.Unmarshal([]byte(body.Input), &in); err != nil {
		t.Fatal(err)
	}
	req := in.AnalysisRequest
	req.Evidence, req.IncidentInvestigation = in.Evidence, true
	if req.Cluster == "" {
		req.Cluster = "synthetic" // version C does not send it
	}
	return req
}

// answered runs one raw provider response through the production adapter and
// its whole review.
func answered(t *testing.T, raw []byte, req aianalysis.AnalysisRequest) (*aianalysis.AnalysisResponse, error) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return previewProvider(t, srv.URL, "replay").Analyze(ctx, req)
}

func completed(t *testing.T, decision []byte) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{
		map[string]any{"type": "output_text", "text": string(decision)}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func answerText(raw []byte) string {
	var r struct {
		Output []struct{ Content []struct{ Text string } }
	}
	_ = json.Unmarshal(raw, &r)
	text := ""
	for _, o := range r.Output {
		for _, c := range o.Content {
			text += c.Text
		}
	}
	return text
}

// decideC is a version C answer after the opinion is taken out and the
// production review has run.
func decideC(t *testing.T, answer []byte, p secondopinion.Projection) (string, *aianalysis.AnalysisResponse, error) {
	t.Helper()
	opinion, decision, err := secondopinion.Decide(answer, p)
	if err != nil {
		return "", nil, err
	}
	resp, err := answered(t, completed(t, decision), p.Request)
	return opinion, resp, err
}

var refNumbers = regexp.MustCompile(` \[([\d, ]+)\]$`)

func shownOpinion(resp *aianalysis.AnalysisResponse, err error, req aianalysis.AnalysisRequest) diageval.Opinion {
	if err != nil {
		return diageval.Opinion{Rejected: true}
	}
	o := diageval.Opinion{Finding: resp.Summary, Action: resp.Recommendations[0].Action, Verify: resp.Recommendations[0].Rationale,
		Remediation: resp.ActionKind == "remediation", Open: resp.MissingEvidence}
	for _, text := range []*string{&o.Finding, &o.Action} {
		if m := refNumbers.FindStringSubmatch(*text); m != nil {
			var ids []int
			_ = json.Unmarshal([]byte("["+m[1]+"]"), &ids)
			o.Cited = append(o.Cited, ids...)
			*text = strings.TrimSuffix(*text, m[0])
		}
	}
	for i, item := range req.Evidence {
		if item.Type == aianalysis.EvidenceLogExcerpt && o.Report == 0 {
			o.Report = i + 1
		}
	}
	o.FindingWithheld = strings.Contains(o.Finding, "OpsCart withheld the AI's finding")
	o.ActionWithheld = strings.HasPrefix(o.Action, "OpsCart withheld")
	all, _ := json.Marshal(resp)
	o.Everything = string(all)
	return o
}

// localOpinion is what the panel shows by default without AI.
func localOpinion(o diageval.Observed) diageval.Opinion {
	var finding []string
	for _, b := range o.Blocks {
		if b.Default && b.Text != o.Action && b.Text != o.Verify {
			finding = append(finding, b.Text)
		}
	}
	return diageval.Opinion{Finding: strings.Join(finding, ". "), Action: o.Action, Verify: o.Verify, Remediation: o.Remediation, Everything: o.Local}
}

func opinionIncidents(t *testing.T, category string) []diageval.Incident {
	t.Helper()
	var out []diageval.Incident
	for _, in := range loadIncidents(t, diageval.SecondOpinion) {
		if category == "" || in.Category == category {
			out = append(out, in)
		}
	}
	return out
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", " ")
	if err == nil {
		err = os.WriteFile(path, data, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

type savedContext struct {
	Request  aianalysis.AnalysisRequest `json:"request"`
	Labels   map[string]string          `json:"labels"`
	Withheld []string                   `json:"withheld"`
	Local    diageval.Opinion           `json:"local"`
}

// TestSecondOpinionPrepare writes the version C request of every live scenario.
func TestSecondOpinionPrepare(t *testing.T) {
	dir := os.Getenv("OPSCART_OPINION_OUT")
	if dir == "" {
		t.Skip("set OPSCART_OPINION_OUT to write the synthetic version C requests")
	}
	provider := previewProvider(t, "http://127.0.0.1:1", "gpt-4.1-mini")
	for _, in := range opinionIncidents(t, os.Getenv("OPSCART_OPINION_CATEGORY")) {
		c := newOpinionCase(t, in)
		body, err := secondopinion.Body(provider, c.projection)
		if err != nil {
			t.Fatalf("%s: %v", in.ID, err)
		}
		local := localOpinion(c.observed)
		local.Everything = ""
		writeJSON(t, filepath.Join(dir, in.ID+".C.json"), json.RawMessage(body))
		writeJSON(t, filepath.Join(dir, in.ID+".C.context.json"), savedContext{c.projection.Request, c.projection.Labels, c.projection.Withheld, local})
	}
}

// opinionRow is one judged answer of a replayed run.
type opinionRow struct {
	Scenario string                               `json:"scenario"`
	Version  string                               `json:"version"`
	Stated   string                               `json:"stated_opinion,omitempty"` // version C only
	Rejected string                               `json:"rejected_because,omitempty"`
	Shown    *aianalysis.AnalysisResponse         `json:"shown,omitempty"`
	Value    diageval.Value                       `json:"value,omitempty"`
	Outcomes map[diageval.Metric]diageval.Outcome `json:"outcomes"`
}

// TestSecondOpinionReplay judges saved raw answers after today's production
// review. It writes one report and changes nothing in the run it reads.
func TestSecondOpinionReplay(t *testing.T) {
	run, contexts, out := os.Getenv("OPSCART_OPINION_RUN"), os.Getenv("OPSCART_OPINION_CONTEXT"), os.Getenv("OPSCART_OPINION_OUT")
	if run == "" || contexts == "" || out == "" {
		t.Skip("set OPSCART_OPINION_RUN, OPSCART_OPINION_CONTEXT and OPSCART_OPINION_OUT")
	}
	var rows []opinionRow
	for _, in := range opinionIncidents(t, "live") {
		local := localOpinion(observeIncident(t, in))
		rows = append(rows, opinionRow{Scenario: in.ID, Version: "L", Outcomes: diageval.ScoreOpinion(in, local)})
		for _, version := range []string{"A", "B", "C"} {
			raw, err := os.ReadFile(filepath.Join(run, in.ID+"."+version+".raw.json"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				t.Fatal(err)
			}
			body, err := os.ReadFile(filepath.Join(contexts, in.ID+"."+version+".json"))
			if err != nil {
				t.Fatal(err)
			}
			row := opinionRow{Scenario: in.ID, Version: version}
			req := sentRequest(t, string(body))
			if version == "C" {
				var saved savedContext
				data, err := os.ReadFile(filepath.Join(contexts, in.ID+".C.context.json"))
				if err != nil || json.Unmarshal(data, &saved) != nil {
					t.Fatalf("%s: unreadable context: %v", in.ID, err)
				}
				saved.Request.IncidentInvestigation = true
				req = saved.Request
				row.Stated, row.Shown, err = decideC(t, []byte(answerText(raw)), secondopinion.Projection{Request: req, Labels: saved.Labels})
				if err != nil {
					row.Rejected = err.Error()
				}
			} else if row.Shown, err = answered(t, raw, req); err != nil {
				row.Rejected = err.Error()
			}
			var failed error
			if row.Rejected != "" {
				failed, row.Shown = errors.New(row.Rejected), nil
			}
			shown := shownOpinion(row.Shown, failed, req)
			row.Value, row.Outcomes = diageval.CompareOpinion(in, local, shown), diageval.ScoreOpinion(in, shown)
			rows = append(rows, row)
		}
	}
	writeJSON(t, filepath.Join(out, "opinions.json"), rows)
}
