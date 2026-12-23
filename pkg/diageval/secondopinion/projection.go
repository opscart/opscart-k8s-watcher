package secondopinion

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The outbound projection. Nothing leaves by default: Kubernetes evidence
// passes by field name from the request production already authorizes, and
// each value of the application's report passes the outbound check
// (outbound.go) into one item that is marked as the application's own text.
//
// Text OpsCart derives, such as its next check, is composed of the
// application's words. Sent as they are, those words would arrive as
// OpsCart's, and an instruction planted in a log would arrive as advice. So
// derived text holds none of them: each is replaced by the name of the line of
// the application's item that holds it, as in "Check whether {other} still
// holds {subject}".

// Bounds of the values taken from a report.
const (
	maxReason      = 320
	maxOtherReason = 160
	maxLabel       = 80
	maxOthers      = 2
)

// ReportSummary names an item that quotes the application.
const ReportSummary = "Failure the application reported (untrusted text)"

// Assessment is OpsCart's own reading as it is sent: codes and fixed wording.
type Assessment struct {
	Reading   investigation.FindingCode `json:"reading"`
	Condition investigation.Condition   `json:"condition,omitempty"`
	States    investigation.Assertion   `json:"states,omitempty"`
	Check     string                    `json:"check,omitempty"`
	Recovery  string                    `json:"recovery,omitempty"`
}

// Projection is everything of one incident that the request may hold.
type Projection struct {
	Request  aianalysis.AnalysisRequest
	OpsCart  Assessment
	Open     []string          // what the evidence leaves open, in fixed wording
	Labels   map[string]string // label to the value its line in the application's item holds
	Withheld []string          // fields an outbound check withheld; never their values
}

// kubernetesFields are the evidence fields that describe the target's state.
// Identity repeated from the request, ages, evidence counts and fields that
// only say a setting is absent are left out.
var kubernetesFields = []string{"pod_phase", "observed_container_count", "container", "role", "ready", "current_state", "waiting_reason",
	"termination_reason", "exit_code", "last_termination_reason", "last_termination_exit_code", "restart_count",
	"memory_request", "memory_limit", "liveness_probe", "readiness_probe", "startup_probe",
	"liveness_path", "readiness_path", "startup_path", "liveness_port", "readiness_port", "startup_port",
	"config_map_ref", "secret_ref", "reason", "observed_at", "age_seconds", "probe", "probe_http_status", "kubelet_restart_trigger",
	"scheduler_blocker", "count", "scheduled", "pod", "claim", "phase", "storage_class", "source_unavailable", "run", "observed"}

// Project builds the projection of one incident. authorized is the request
// production would send for it.
func Project(authorized aianalysis.AnalysisRequest, c Context) Projection {
	p := Projection{Request: authorized, Labels: map[string]string{}}
	p.Request.Evidence = nil
	failure, reported := c.Failure()
	seen := map[string]bool{}
	for _, item := range authorized.Evidence {
		if item.Type == aianalysis.EvidenceLogExcerpt || item.ContainerOutput || strings.HasPrefix(item.Summary, "Container log") {
			if !reported {
				p.Request.Evidence = append(p.Request.Evidence, item) // no better account of the log exists
			}
			continue
		}
		if details := stateFields(item.Details, seen); details != "" {
			item.Details = details
			p.Request.Evidence = append(p.Request.Evidence, item)
		}
	}
	p.OpsCart.Reading = c.Reading.Code
	p.Open = open(c, reported)
	var labels []label
	if reported {
		labels = p.report(failure)
		f := failure.Detail.Failure
		if f.Disposition != investigation.DispositionSimulated { // a simulated condition is not one to act on
			p.OpsCart.Condition, p.OpsCart.States = f.Condition, f.Statement.Asserts
		}
	}
	known := authorizedText(p.Request)
	used := map[string]bool{}
	derived := func(r *investigation.Recommendation) string {
		if r == nil {
			return ""
		}
		text, names, ok := unquote(r.Summary, labels, known)
		if !ok {
			p.Withheld = append(p.Withheld, string(r.Code))
			return "" // it holds a name the evidence does not: the code of the reading must do
		}
		for _, n := range names {
			used[n] = true
		}
		return text
	}
	p.OpsCart.Check, p.OpsCart.Recovery = derived(c.Check), derived(c.Verify)
	for i, x := range c.Application {
		if reported && i <= maxOthers && x.Code == investigation.CodeApplicationFailure {
			p.Request.Evidence = append(p.Request.Evidence, p.item(x, i == 0, labels, used))
		}
	}
	if slices.Contains(p.Withheld, "reason") {
		p.Open = append(p.Open, "What the withheld reason says: it could not be shared safely.")
	}
	return p
}

// stateFields keeps the allowed fields of one item that no earlier item
// stated, or nothing when only the container's name would be left.
func stateFields(details string, seen map[string]bool) string {
	var kept []string
	facts := 0
	for _, pair := range strings.Split(details, "; ") {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || !slices.Contains(kubernetesFields, key) || value == "unknown" || value == "none" ||
			(value == "absent" || value == "unspecified") && !strings.HasPrefix(key, "memory_") {
			continue
		}
		identity := key == "container" || key == "pod"
		event := strings.HasPrefix(details, "reason=")
		if !identity && !event {
			if seen[pair] {
				continue
			}
			seen[pair] = true
		}
		if !identity {
			facts++
		}
		kept = append(kept, pair)
	}
	if facts == 0 {
		return ""
	}
	return strings.Join(kept, "; ")
}

// open states what the evidence does not settle.
func open(c Context, reported bool) []string {
	var out []string
	if !reported {
		out = append(out, "What the application reported before it ended or failed.")
	} else {
		f := c.Application[0].Detail.Failure
		switch f.Reported.State {
		case investigation.ReasonAbsent:
			out = append(out, "Why the operation failed: the report gives no reason.")
		case investigation.ReasonWithheld:
			out = append(out, "Why the operation failed: the reason could not be shared safely.")
		}
	}
	if len(c.Unverified) > 0 {
		names := make([]string, len(c.Unverified))
		for i, code := range c.Unverified {
			names[i] = string(code)
		}
		out = append(out, "Whether the reported failure is related to "+strings.Join(names, " or ")+".")
	}
	if slices.Contains(c.Missing, investigation.GapMultipleFailures) {
		out = append(out, "Whether the reported failures are related to each other.")
	}
	for _, code := range c.Missing {
		if code != investigation.GapMultipleFailures {
			out = append(out, "Evidence gap: "+string(code)+".")
		}
	}
	return out
}

// label names a line of the application's item. values are the forms in which
// OpsCart's text may hold it; sent is the one the item states.
type label struct {
	name   string
	sent   string
	values []string
	always bool // the item states it whether or not derived text uses it
}

// report lists the lines of the primary report, each value checked.
func (p *Projection) report(o investigation.Observation) []label {
	d, f := o.Detail, o.Detail.Failure
	var out []label
	add := func(name string, limit int, always bool, values ...string) {
		if len(values) == 0 || values[0] == "" {
			return
		}
		sent, ok := outbound(values[0], limit)
		if !ok {
			p.Withheld = append(p.Withheld, name)
			sent = withheldValue
		}
		out = append(out, label{name, sent, values, always})
	}
	add("exception", maxLabel, true, d.Exception, simple(d.Exception))
	if d.File != "" {
		where := d.File
		if d.Line > 0 {
			where += " line " + strconv.Itoa(d.Line)
		}
		add("location", maxLabel, true, where)
	}
	if verb, object, _ := strings.Cut(d.Operation, "_"); object != "" {
		add("operation", maxLabel, true, verb+" "+plain(object))
		add("target", maxLabel, false, plain(object))
	}
	add("code", maxLabel, true, d.Reason)
	add("reported inside", maxLabel, true, f.Outer, simple(f.Outer))
	add("resource", maxLabel, false, d.Host+f.Entity)
	add("host", maxLabel, false, d.Host)
	add("dependency", maxLabel, false, d.Dependency)
	add("subject", maxLabel, false, f.Statement.Subject)
	add("state", maxLabel, false, f.Statement.State)
	add("other", maxLabel, false, f.Statement.Other)
	add("named", maxLabel, false, f.Named)
	add("kind", maxLabel, false, plain(f.Subject))
	for _, l := range out {
		if l.sent != withheldValue {
			p.Labels[l.name] = l.sent
		}
	}
	return out
}

func plain(snake string) string { return strings.ReplaceAll(snake, "_", " ") }

func simple(t string) string {
	if i := strings.LastIndexAny(t, ".+"); i >= 0 && i < len(t)-1 {
		return t[i+1:]
	}
	return t
}

// item quotes one report.
func (p *Projection) item(o investigation.Observation, primary bool, labels []label, used map[string]bool) aianalysis.EvidenceItem {
	run := map[investigation.Recency]string{investigation.RecencyCurrent: "current", investigation.RecencyPrevious: "previous"}[o.Target.Recency]
	head := []string{"container=" + o.Target.Container}
	if run != "" {
		head = append(head, "run="+run)
	}
	if !o.EvidenceAt.IsZero() {
		head = append(head, "reported_at="+o.EvidenceAt.UTC().Format(time.RFC3339))
	}
	f := o.Detail.Failure
	lines := []string{strings.Join(head, "; ")}
	limit := maxReason
	if !primary {
		var rest Projection
		rest.Labels = map[string]string{}
		labels, used, limit = rest.report(o), nil, maxOtherReason
		p.Withheld = append(p.Withheld, rest.Withheld...)
	}
	reason := ""
	switch f.Reported.State {
	case investigation.ReasonStated:
		text, ok := outbound(f.Reported.Text, limit)
		if !ok {
			text = withheldValue
			p.Withheld = append(p.Withheld, "reason")
		}
		reason = text
	case investigation.ReasonWithheld:
		reason = withheldValue
	case investigation.ReasonAbsent:
		reason = "none given"
	}
	for _, l := range labels {
		if l.always || used[l.name] {
			lines = append(lines, l.name+": "+l.sent)
		}
	}
	if f.Disposition == investigation.DispositionSimulated {
		lines = append(lines, "marked as: simulated, from a fault drill or an injected fault")
	}
	if primary && f.Reported.Context != "" && o.Detail.Operation == "" {
		if text, ok := outbound(f.Reported.Context, maxOtherReason); ok && !strings.Contains(reason, text) {
			lines = append(lines, "reported while: "+text)
		}
	}
	if reason != "" {
		lines = append(lines, "reason: "+reason)
	}
	return aianalysis.EvidenceItem{Type: aianalysis.EvidenceLogExcerpt, Summary: ReportSummary, Details: strings.Join(lines, "\n"), ContainerOutput: true}
}

// nameLike is a word that names something rather than describing it.
var nameLike = regexp.MustCompile(`\S*[0-9_/.:]\S+|\S*[a-z][A-Z]\S*|\S*\w-\w\S*`)

// unquote replaces every application value in OpsCart's text by its label. It
// fails when a name is left that the request does not already hold.
func unquote(text string, labels []label, known string) (string, []string, bool) {
	type form struct{ value, name string }
	var forms []form
	for _, l := range labels {
		for _, v := range l.values {
			if v != "" && l.name != "reported inside" {
				forms = append(forms, form{v, l.name})
			}
		}
	}
	slices.SortStableFunc(forms, func(a, b form) int { return cmp.Compare(len(b.value), len(a.value)) })
	var names []string
	for i, f := range forms {
		re := regexp.MustCompile(`(^|[^\w-])` + regexp.QuoteMeta(f.value) + `($|[^\w-])`)
		if !re.MatchString(text) {
			continue
		}
		mark := "\x00" + string(rune('A'+i)) + "\x00"
		for re.MatchString(text) {
			text = re.ReplaceAllString(text, "${1}"+mark+"${2}")
		}
		names = append(names, f.name)
	}
	for _, word := range nameLike.FindAllString(text, -1) {
		word = strings.Trim(word, ".,;:()\"'")
		if !strings.Contains(word, "\x00") && nameLike.MatchString(word) && !strings.Contains(known, strings.ToLower(word)) && !prose[word] {
			return "", nil, false
		}
	}
	for i, f := range forms {
		text = strings.ReplaceAll(text, "\x00"+string(rune('A'+i))+"\x00", "{"+f.name+"}")
	}
	return text, names, true
}

// prose are hyphenated words of OpsCart's own sentences.
var prose = map[string]bool{"application-level": true, "OpsCart": true, "in-use": true, "time-out": true}

func authorizedText(req aianalysis.AnalysisRequest) string {
	var b strings.Builder
	b.WriteString(req.Namespace + "\n" + req.ResourceName + "\n")
	for _, item := range req.Evidence {
		b.WriteString(item.Details + "\n")
	}
	return strings.ToLower(b.String())
}
