package main

import (
	"fmt"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// evidenceReview organizes a previewed request for approval: which container
// run it describes, whether an application log excerpt is in it, and its
// items by kind. It is derived from the sanitized request alone and changes
// nothing in it.
type evidenceReview struct {
	Container string `json:"container,omitempty"`
	Run       string `json:"run,omitempty"`
	Excerpt   bool   `json:"excerpt"`
	LogTitle  string `json:"log_title"`
	LogText   string `json:"log_text"`
	Masked    bool   `json:"cluster_masked"`
	Warning   string `json:"warning,omitempty"` // about the destination
	// How identifiers in this request are masked, and what that reveals.
	Mode     string `json:"disclosure_mode"`
	ModeText string `json:"disclosure_text"`
	// ChooseContainer: no container was established, so none was read. The
	// operator may name one; the page never submits its own default for it.
	ChooseContainer bool            `json:"choose_container,omitempty"`
	Groups          []evidenceGroup `json:"groups"`
}

type evidenceGroup struct {
	Label   string                `json:"label"`
	Indexes []int                 `json:"indexes"`
	Excerpt bool                  `json:"excerpt,omitempty"` // opened for review
	Items   []evidencePreviewItem `json:"-"`
}

var evidenceGroupOrder = []string{"Application log excerpt", "Application log signals", "Workload & container state",
	"Configuration & probes", "Events", "Incident history", "Log availability", "Other evidence"}

func evidenceGroupLabel(item evidencePreviewItem) string {
	if item.Summary == containerLogAvailability {
		return "Log availability"
	}
	switch aianalysis.EvidenceType(item.Type) {
	case aianalysis.EvidenceLogExcerpt:
		return "Application log excerpt"
	case aianalysis.EvidenceLogSignals:
		return "Application log signals"
	case aianalysis.EvidenceObservation, aianalysis.EvidenceMetric:
		return "Workload & container state"
	case aianalysis.EvidenceConfiguration:
		return "Configuration & probes"
	case aianalysis.EvidenceEvent:
		return "Events"
	case aianalysis.EvidenceLifecycle:
		return "Incident history"
	}
	return "Other evidence"
}

// reviewPolicy is what the server's policy lets a request carry: incident
// evidence at all, a log excerpt in it, and whether logs are read here.
type reviewPolicy struct {
	Incident, Excerpts, LogReads bool
	Disclosure                   aianalysis.DisclosureMode // of the previewed request
}

func (srv *server) reviewPolicy() reviewPolicy {
	return reviewPolicy{Incident: srv.incidentEvidenceEnabled, Excerpts: srv.permitsLogExcerpts(), LogReads: srv.permitsLocalLogReads(), Disclosure: srv.disclosureMode}
}

// newEvidenceReview reviews the items of a disclosed request.
func newEvidenceReview(items []evidencePreviewItem, disclosure aianalysis.RequestPreview, focus investigationFocus, policy reviewPolicy) evidenceReview {
	r := evidenceReview{Container: focus.Container, Run: focus.Run,
		Masked: strings.Contains(disclosure.Summary, "\nCluster [CLUSTER_")}
	r.Mode, r.ModeText = reviewedMode(policy.Disclosure)
	if first, _, _ := strings.Cut(disclosure.Summary, "\n"); strings.HasPrefix(first, "Warning") {
		r.Warning = first
	}
	grouped := map[string]*evidenceGroup{}
	var gap *evidencePreviewItem
	outcomeOnly, earlier := false, false
	for i, item := range items {
		label := evidenceGroupLabel(item)
		g := grouped[label]
		if g == nil {
			g = &evidenceGroup{Label: label, Excerpt: item.Type == string(aianalysis.EvidenceLogExcerpt)}
			grouped[label] = g
		}
		g.Items, g.Indexes = append(g.Items, item), append(g.Indexes, item.Index)
		r.Excerpt = r.Excerpt || g.Excerpt
		if head, _, _ := strings.Cut(item.Details, "\n"); g.Excerpt {
			fields := evidenceDetailFields(head)
			outcomeOnly = outcomeOnly || fields["observed"] == "exit_status_only"
			earlier = earlier || fields["log_position"] == "before_unexamined_records"
		}
		if item.Summary == containerLogAvailability && gap == nil {
			gap = &items[i]
		}
		if r.Container == "" && (g.Excerpt || item.Summary == containerLogAvailability) {
			identity, _, _ := strings.Cut(item.Details, "\n")
			fields := evidenceDetailFields(identity)
			r.Container, r.Run = fields["container"], fields["run"]
		}
	}
	for _, label := range evidenceGroupOrder {
		if g := grouped[label]; g != nil {
			r.Groups = append(r.Groups, *g)
		}
	}
	r.ChooseContainer = gap != nil && evidenceDetailFields(gap.Details)["source_unavailable"] == "no_unambiguous_container"
	r.LogTitle, r.LogText = reviewedLogs(r.Excerpt, gap, policy)
	if outcomeOnly {
		r.LogText = "It says only how the process ended. The log read holds no failure that explains why. " + r.LogText
	}
	if earlier {
		r.LogText = "It holds a failure from before log records that were not read, so it is not shown to have lasted. " + r.LogText
	}
	return r
}

func reviewedMode(mode aianalysis.DisclosureMode) (name, text string) {
	if mode == aianalysis.DisclosureBalanced {
		return "Balanced", "Private IPv4 addresses keep their first two octets and operational logins up to three characters, for example 10.111.x.x [IP-1]. " +
			"These partial identifiers reveal limited operational information and may allow reidentification. Recognized credentials are never shown in part."
	}
	return "Strict", "Recognized addresses, logins and host names are replaced whole with aliases. Recognized credentials are never shown in part."
}

// reviewedLogs says what the request carries from logs. A gap is worded from
// the reason the collector recorded; one it does not name stays general.
func reviewedLogs(excerpt bool, gap *evidencePreviewItem, policy reviewPolicy) (title, text string) {
	switch {
	case excerpt:
		return "Sanitized application log excerpt included", "Review the masked content for sensitive data before approving."
	case !policy.Incident:
		return "No container log content is included", "This request carries the published scan and incident history."
	case !policy.LogReads:
		return "No container log content is included", "Container log reads are disabled on this server."
	case !policy.Excerpts:
		return "No container log content is included", "AI log sharing for incident evidence is off by server policy."
	}
	title, text = "No application log excerpt included", "The provider will only see Kubernetes evidence."
	if gap != nil {
		if why := logGapReason(evidenceDetailFields(gap.Details)); why != "" {
			text = why + " " + text
		}
		text += fmt.Sprintf(" Item [%d] records why.", gap.Index)
	}
	return title, text
}

func logGapReason(fields map[string]string) string {
	switch fields["observed"] {
	case "empty_log_stream":
		return "The selected run produced no log output."
	case "failures_followed_by_success_or_handled":
		return "The log was read. Each failure in it was followed by a matching success or was handled, so none is included."
	case "only_isolated_failures_in_ready_container":
		return "The container is ready and has not failed recently. Its log holds only isolated errors, which are included only if you choose the container and run under Container logs on the Evidence tab."
	case "no_shareable_diagnostic_excerpt":
		return "The log was read, but OpsCart found no diagnostic excerpt in it that it can share."
	}
	switch fields["source_unavailable"] {
	case "log_reads_disabled":
		return "Container log reads are disabled on this server."
	case "access_denied":
		return "Kubernetes denied OpsCart access to the container log."
	case "timed_out", "read_failed", "canceled":
		return "The container log could not be collected."
	case "run_changed_during_read":
		return "The container started another run while its log was read, so nothing of it was kept. Preview again."
	case "run_not_confirmed":
		return "OpsCart could not confirm that the log it read is of the selected run. Preview again."
	case "log_not_retained", "not_found":
		return "Kubernetes no longer retains a log for the selected run."
	case "current_run_not_running", "no_observed_container_run":
		return "The container has no run with a log to read."
	case "container_excluded":
		return "Logs of this infrastructure container are not shared with an AI provider."
	case "no_unambiguous_container":
		return "OpsCart could not determine which container to read. Choose one under Container logs on the Evidence tab."
	case "run_unknown", "container_status_not_observed":
		return "OpsCart could not determine which container run to read."
	}
	return ""
}

// Review is the previewed request organized for approval.
func (d investigationAIPageData) Review() evidenceReview {
	p := d.Previewed
	if p == nil {
		return evidenceReview{}
	}
	return newEvidenceReview(p.Items, p.Disclosure, investigationFocus{Container: p.Container, Run: p.Run},
		reviewPolicy{Incident: d.IncidentEvidenceEnabled, Excerpts: d.LogExcerptsAllowed, LogReads: d.LocalLogReads, Disclosure: p.Mode})
}

// CitedEvidence and OtherEvidence split the evidence a result used so what
// supports it is read first. Every item keeps the number it was sent with.
func (d investigationAIPageData) CitedEvidence() []aiEvidenceRow { return d.usedEvidence(true) }
func (d investigationAIPageData) OtherEvidence() []aiEvidenceRow { return d.usedEvidence(false) }

func (d investigationAIPageData) usedEvidence(cited bool) []aiEvidenceRow {
	var out []aiEvidenceRow
	for _, row := range d.UsedEvidence() {
		if row.Cited == cited {
			out = append(out, row)
		}
	}
	return out
}
