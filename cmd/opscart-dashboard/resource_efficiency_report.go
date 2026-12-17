package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

// maxReviewExportForm bounds a POSTed selection (about 25,000 tokens).
const maxReviewExportForm = 1 << 20

type reviewReportRow struct {
	Resource reviewResource
	Finding  analyzer.WasteFinding
}

type reviewReport struct {
	Model                  reviewModel
	Rows                   []reviewReportRow
	Resources              []reviewResource
	Scope, Filters         string
	Categories, Namespaces []reviewBreakdown
	Storage                storageEvidence
}

// reviewScope is an export request: explicit selection, or filters that
// match the inventory across all pages.
type reviewScope struct {
	Category, Namespace, Kind, Search string
	Zero                              bool
	Selected                          []string
	Evidence                          string
}

func parseReviewScope(form url.Values) reviewScope {
	return reviewScope{
		Category: form.Get("category"), Namespace: form.Get("namespace"), Kind: form.Get("kind"),
		Search: strings.ToLower(strings.TrimSpace(form.Get("search"))), Zero: form.Get("zero") == "true",
		Selected: form["selected"], Evidence: form.Get("evidence"),
	}
}

func (s reviewScope) filterText() string {
	var parts []string
	for _, pair := range [][2]string{{"Category", s.Category}, {"Namespace", s.Namespace}, {"Type", s.Kind}, {"Search", s.Search}} {
		if pair[1] != "" {
			parts = append(parts, pair[0]+": "+pair[1])
		}
	}
	if s.Zero {
		parts = append(parts, "Zero replicas only")
	}
	if len(parts) == 0 {
		return "None"
	}
	return strings.Join(parts, "; ")
}

func (s reviewScope) matches(r reviewResource) bool {
	if (s.Category != "" && r.Category != s.Category) || (s.Kind != "" && r.Kind != s.Kind) ||
		(s.Namespace != "" && reviewNamespaceLabel(r.Namespace) != s.Namespace) || (s.Zero && !r.Zero) {
		return false
	}
	if s.Search == "" {
		return true
	}
	hay := r.Name + " " + r.Kind + " " + r.Namespace
	for _, f := range r.Findings {
		hay += " " + f.Category + " " + f.Observed
	}
	return strings.Contains(strings.ToLower(hay), s.Search)
}

// buildReviewReport resolves the export scope. An explicit selection
// overrides filters and is honoured exactly or rejected. Rows follow
// inventory order and canonical finding order, so equivalent evidence always
// exports in the same order.
func buildReviewReport(m reviewModel, form url.Values) (reviewReport, *selectionError) {
	scope := parseReviewScope(form)
	report := reviewReport{Model: m, Filters: scope.filterText()}
	if len(scope.Selected) > 0 {
		selected, err := resolveSelection(m, scope.Selected, scope.Evidence)
		if err != nil {
			return reviewReport{}, err
		}
		report.Resources, report.Filters = selected, "Explicit resource selection (filters ignored)"
		report.Scope = fmt.Sprintf("Selected resources (%d)", len(selected))
	} else {
		for _, r := range m.Resources {
			if scope.matches(r) {
				report.Resources = append(report.Resources, r)
			}
		}
		report.Scope = fmt.Sprintf("All matching filtered resources across all pages (%d)", len(report.Resources))
	}
	categories, namespaces := map[string]int{}, map[string]int{}
	for _, r := range report.Resources {
		categories[r.Category] += len(r.Findings)
		namespaces[reviewNamespaceLabel(r.Namespace)] += len(r.Findings)
		report.Storage.add(r)
		for _, f := range r.Findings {
			report.Rows = append(report.Rows, reviewReportRow{Resource: r, Finding: f})
		}
	}
	report.Storage.CoverageIncomplete = m.Storage.CoverageIncomplete
	report.Categories = reviewCategoryBars(categories)
	report.Namespaces = reviewBars(namespaces)
	return report, nil
}

var reviewExportWriters = map[string]struct {
	contentType string
	write       func(http.ResponseWriter, reviewReport) error
}{
	"csv":  {"text/csv; charset=utf-8", func(w http.ResponseWriter, r reviewReport) error { return writeReviewCSV(w, r) }},
	"html": {"text/html; charset=utf-8", func(w http.ResponseWriter, r reviewReport) error { return writeReviewHTML(w, r) }},
	"xlsx": {xlsxCTPrefix + "sheet", func(w http.ResponseWriter, r reviewReport) error { return writeReviewXLSX(w, r) }},
}

// handleResourceEfficiencyExport serves filtered exports by GET and explicit
// selections by GET or POST; POST keeps large selections out of the URL.
func (srv *server) handleResourceEfficiencyExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxReviewExportForm)
	}
	if err := r.ParseForm(); err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeSelectionError(w, &selectionError{Status: status, Code: "selection_invalid",
			Message: "The export request could not be read. Use filters for very large exports, or reload and try again."})
		return
	}
	view, ok := srv.reviewEvidence(w, r)
	if !ok {
		return
	}
	m := view.Model
	if m.Coverage == reviewAuditUnavailable {
		http.Error(w, "resource audit unavailable", http.StatusServiceUnavailable)
		return
	}
	writer, supported := reviewExportWriters[r.Form.Get("format")]
	if !supported {
		http.Error(w, "unsupported report format", http.StatusBadRequest)
		return
	}
	report, selErr := buildReviewReport(m, r.Form)
	if selErr != nil {
		writeSelectionError(w, selErr)
		return
	}
	name := "resource-efficiency"
	if m.Status == availStale {
		name += "-HISTORICAL"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", writer.contentType)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"."+r.Form.Get("format")+"\"")
	// Writers render completely before writing; an error here means the
	// client went away after headers were sent, so there is no one to tell.
	_ = writer.write(w, report)
}

func writeSelectionError(w http.ResponseWriter, e *selectionError) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(e)
}
