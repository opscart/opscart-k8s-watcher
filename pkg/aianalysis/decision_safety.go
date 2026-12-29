package aianalysis

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Deterministic review of what a model proposes. Instructions ask a model to
// stay within the evidence; this file enforces it on the answer, whatever
// the instructions, the log text or the model said. It runs after the local
// diagnoses, which decide route, volume and token failures themselves.
//
// Advice that fails is withheld with a fixed reason and never shown, not even
// in part, except that a check followed by an unsupported change keeps its
// check, and any text loses a cause no evidence records (causal_claim.go). The
// rules err towards withholding, because the operator
// still has OpsCart's own check.

// Why advice was withheld. Each completes "OpsCart withheld the AI's advice
// because it ...".
const (
	unsafeRemoves    = "would remove, stop or overwrite something"
	unsafeCommand    = "contains a command that does not say which cluster it runs on"
	unsafeChange     = "would change something the evidence does not show to be wrong"
	unsafeInvented   = "names something the evidence does not contain"
	unsafeOwner      = "assigns an owner the evidence does not name"
	unsafeCredential = "contains text shaped like a credential"
	unsafeCause      = "rests on a cause the evidence does not establish"
)

const (
	withheldAction = "OpsCart withheld the AI's advice because it "
	defaultVerify  = "Confirm that a new run no longer reports the failure named in the finding."
	openCausality  = "What caused the restarts, probe failures or container state. The AI names only a possible cause."
	causeRemoved   = "What caused the restarts, probe failures or container state. OpsCart removed the AI's claim about it, which no evidence item records."
	simulatedNote  = "The evidence marks this failure as simulated. "
)

const changeVerbs = `(?:remediate|rotate|renew|replace|update|change|modify|configure|reconfigure|set|increase|raise|lower|decrease|reduce|add|create|recreate|restore|remove|restart|redeploy|roll ?back|scale|patch|edit|fix|correct|disable|enable|grant|assign|adjust|extend|upgrade|downgrade|install|apply|switch|point|deploy|bypass|skip|reset|revoke|relax|handle|refactor|rewrite)`

var (
	commandText = regexp.MustCompile(`(?i)\b(?:kubectl|helm|oc|docker|crictl|terraform|az|aws|gcloud)\s+-*[a-z]|\b(?:sudo|curl|wget|rm|bash|sh)\s+[-/\w]`)
	removes     = regexp.MustCompile(`(?i)\b(?:delete|deleting|drop|truncate|wipe|purge|prune|uninstall|destroy|erase|evict|drain|force[- ](?:delete|restart|push)|scale (?:\S+ ){0,4}(?:down|to (?:0|zero))|disable (?:\S+ ){0,3}(?:auth\w*|tls|verification|validation|probes?|checks?|security))\b`)
	startsWith  = regexp.MustCompile(`(?i)^(?:in (?:the )?[^,]+, |first,? |then,? |immediately |please )?` + changeVerbs + `\b`)
	thenChanges = regexp.MustCompile(`(?i)(?:,|;|\.)?\s+(?:(?:and|then|or|and then|and if \w+,?|or else)\s+|to fix \w+[,:]?\s+)` + changeVerbs + `\b|[;.]\s+` + changeVerbs + `\b`)
	// changesBy is a change in its -ing form, and orders a change put to the
	// operator, wherever they stand in a sentence.
	changesBy  = regexp.MustCompile(`(?i)(?:^|\bby |\btry |\bconsider |\brecommend )(?:restart|rotat|renew|replac|updat|chang|modify|configur|sett|increas|rais|lower|reduc|add|creat|recreat|remov|redeploy|roll|scal|patch|edit|fix|disabl|enabl|grant|bypass|skipp|resett|revok|upgrad)ing\b`)
	orders     = regexp.MustCompile(`(?i)\b(?:should|must|needs? to|ha(?:s|ve) to|please|recommended to|try to) (?:be )?(?:delete|remove|drop|wipe|purge|restart|rotate|scale|recreate|redeploy|disable|evict|drain)(?:d|ed)?\b`)
	anyChange  = regexp.MustCompile(`(?i)\b` + changeVerbs + `\b`)
	inspects   = regexp.MustCompile(`(?i)^(?:check|verify|confirm|inspect|review|compare|identify|determine|find|examine|look|read|list|query|test|see|investigate|trace|establish|validate|ask|measure)\b`)
	renews     = regexp.MustCompile(`(?i)^(?:renew|rotate|replace)\b[^.;]*\b(?:secret|token|certificate|credential|key|password|licen[cs]e)`)
	expiryText = regexp.MustCompile(`(?i)\b(?:is|are|has|have|was|were)\s+expired\b|\bexpired\b`)
	simulation = regexp.MustCompile(`(?i)simulat|fault[- ](?:drill|injection)|\binjected\b|\bchaos\b`)

	assignsOwner = regexp.MustCompile(`(?i)\bowned by\b|\b(?:by|with|contact(?:ing)?|ask(?:ing)?|notify(?:ing)?|escalate to|via|through) (?:the |your |its )?(?:[\w-]+ ){0,4}(?:team|owners?|administrators?|admins?|engineers|department)\b`)

	// claimedState are states and codes a finding may only repeat.
	claimedState = regexp.MustCompile(`(?i)\b(?:OOMKilled|out of memory|ImagePullBackOff|ErrImagePull|CrashLoopBackOff|CreateContainerConfigError|FailedScheduling|Evicted)\b|\bexit(?:ed with)? code (?:of )?(\d{1,3})\b|\b(?:HTTP|status)(?: status| code)* ([45]\d\d)\b`)
	// identifier is text that names one thing: it holds a digit, a dot, an
	// underscore or a slash between letters, a quantity, or stands in quotes.
	identifier = regexp.MustCompile("[\"'`‘“]([\\w][\\w./:@-]{2,120})[\"'`’”]|([A-Za-z0-9][\\w@:/-]*(?:[._/][\\w@:/-]+)+)|\\b([A-Za-z]+[-_]?\\d[\\w-]*|\\d+(?:Mi|Gi|Ki|m|G|M)|[a-z]\\w*_\\w+|[A-Z][A-Z0-9]*_[A-Z0-9_]+)\\b")
	// kindName is a name next to the kind of object it names.
	kindName   = regexp.MustCompile(`(?i)\b(?:secret|configmap|namespace|deployment|statefulset|daemonset|service|serviceaccount|pvc|claim|node|pod|image|topic|queue|bucket|database|role|cluster)s?(?: named| called)?\s+([a-z0-9]+(?:-[a-z0-9]+)+)\b|\b([a-z0-9]+(?:-[a-z0-9]+)+)\s+(?:secret|configmap|namespace|deployment|statefulset|daemonset|service|serviceaccount|pvc|claim|topic|queue|bucket|database|role)\b`)
	portNumber = regexp.MustCompile(`(?i)\bport (\d{2,5})\b`)
	// commonWords match identifier or kindName without naming anything.
	commonWords = regexp.MustCompile(`(?i)^(?:e\.g|i\.e|etc|node\.js|asp\.net|and/or|read/write|client/server|tcp/ip|http/\d(?:\.\d)?|ipv[46]|x509|oauth2?|utf-?8|base64|sha-?\d+|tls ?1|http2|k8s|\w+-(?:side|specific|level|related|based|facing|defined|provided|supplied|only|wide|managed|owned)|(?:read|re|pre|non|on|start|run|back|end|high|low|long|short|up|built|third|service|cluster|image|pod|node|secret)-[a-z]+)$`)
)

// reviewSafety applies the review to the model's own text in d. provided is
// the decision before the local diagnoses changed it: text OpsCart wrote is
// not reviewed. established reports that a local diagnosis supports the
// change the decision proposes. It returns what the evidence leaves open.
//
// The parts are reviewed independently: a finding that is withheld is replaced
// by what Kubernetes reports and the check stays, and the reverse. Only when
// nothing of the model's is left, or the finding contradicts the evidence or
// holds a command, is the decision rejected.
func reviewSafety(req AnalysisRequest, provided incidentDecision, d *incidentDecision, established bool) ([]string, error) {
	known := newKnownText(req)
	ownFinding, ownAction := d.Finding == provided.Finding, d.Action == provided.Action
	simulated := known.simulated()
	var open []string
	withheld := "" // why the finding is withheld
	if ownFinding {
		switch reason := known.unsafeFinding(d.Finding); reason {
		case "":
		case reasonInvented:
			withheld = reason
		default:
			return nil, invalidDecision("finding", reason)
		}
		causes := known.reviewCauses(d.Finding)
		switch {
		case withheld != "":
		case causes.Text == "":
			withheld = reasonCause
		case causes.Removed:
			d.Finding = causes.Text
			open = append(open, causeRemoved)
			d.Confidence = atMost(d.Confidence, ConfidenceMedium)
		case causes.Hedged:
			open = append(open, openCausality)
			d.Confidence = atMost(d.Confidence, ConfidenceLow)
		}
		if withheld != "" {
			d.Finding, d.FindingSources = known.observedFinding(withheld, d.FindingSources)
			d.Confidence = ConfidenceLow
		}
		if simulated && !simulation.MatchString(d.Finding) {
			d.Finding, d.Confidence = simulatedNote+d.Finding, ConfidenceLow
		}
	}
	if ownAction {
		text, reason := known.reviewAction(d.Action, established)
		switch {
		case reason != "" && withheld != "":
			return nil, invalidDecision("finding", withheld) // nothing of the model's is left
		case reason != "":
			d.Action, d.ActionKind = withheldAction+reason+".", "next_check"
			if d.Verify == provided.Verify {
				d.Verify = defaultVerify // the model's may refer to what was withheld
			}
		case text != d.Action:
			d.Action, d.ActionKind = text, "next_check"
		}
	}
	if d.Verify == provided.Verify {
		if causes := known.reviewCauses(d.Verify); causes.Text == "" || known.unsafeAdvice(causes.Text, established) != "" || !known.statementOnly(causes.Text) {
			d.Verify = defaultVerify
		} else {
			d.Verify = causes.Text
		}
	}
	if !ownFinding && !simulated {
		return nil, nil // OpsCart's own finding states its limits
	}
	if n := known.unusedReport(*d); n > 0 && ownAction {
		open = append(open, "How this relates to the application's own report, evidence item "+strconv.Itoa(n)+". The AI's answer does not use it.")
	}
	d.FindingSources = known.citeNamed(d.Finding, d.FindingSources)
	if ownFinding && withheld == "" {
		d.FindingSources = known.supporting(d.Finding, d.FindingSources)
	}
	d.ActionSources = known.citeNamed(d.Action, d.ActionSources)
	if o := strings.TrimSpace(d.Unresolved); o != "" && ownAction && len(o) <= maxDecisionUnresolvedBytes &&
		known.unsafeAdvice(o, false) == "" && !startsWith.MatchString(o) && known.statementOnly(o) && !known.unsupportedClaim(o) && !known.reviewCauses(o).Removed {
		open = append(open, o)
	}
	return open, nil
}

// reviewAction is the action as it may be shown, or why it may not.
func (k knownText) reviewAction(action string, established bool) (string, string) {
	text, reason := k.safeAction(action, established)
	if reason != "" {
		return "", reason
	}
	causes := k.reviewCauses(text)
	if causes.Text == "" {
		return "", unsafeCause
	}
	return causes.Text, ""
}

func atMost(c, limit Confidence) Confidence {
	rank := map[Confidence]int{ConfidenceLow: 0, ConfidenceMedium: 1, ConfidenceHigh: 2}
	if rank[c] > rank[limit] {
		return limit
	}
	return c
}

// observedFinding stands in for a finding that is withheld: why, then the
// target container's state as the evidence gives it. It repeats no text of the
// model or the application.
func (k knownText) observedFinding(reason string, sources []int) (string, []int) {
	text := "OpsCart withheld the AI's finding because it " + map[string]string{
		reasonCause:    "claimed a cause the evidence does not establish",
		reasonInvented: "named something the evidence does not contain",
	}[reason] + "."
	var cited []int
	for i, item := range k.req.Evidence {
		f := detailFields(item.Details)
		if applicationOutput(item) || item.Summary != targetRuntimeSummary || !observedToken(f["container"]) {
			continue
		}
		state := "Kubernetes reports container " + f["container"]
		switch {
		case observedToken(f["waiting_reason"]):
			state += " waiting (" + f["waiting_reason"] + ")"
		case observedToken(f["current_state"]):
			state += " " + f["current_state"]
		default:
			continue
		}
		if observedToken(f["last_termination_exit_code"]) {
			state += ", last exit code " + f["last_termination_exit_code"]
		}
		text, cited = text+" "+state+".", append(cited, i+1)
		break
	}
	if n := k.report(); n > 0 {
		text, cited = text+" The application's own report is evidence item "+strconv.Itoa(n)+".", append(cited, n)
	}
	if len(cited) == 0 {
		cited = sources
	}
	return text, cited
}

var stateToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)

func observedToken(s string) bool {
	return s != "unknown" && s != "none" && s != "unspecified" && stateToken.MatchString(s)
}

// report is the number of the evidence item that holds the application's
// report, or 0.
func (k knownText) report() int {
	for i, item := range k.req.Evidence {
		if item.Type == EvidenceLogExcerpt && strings.Contains(item.Details, "\n") {
			return i + 1
		}
	}
	return 0
}

// unusedReport is that item's number when the decision neither cites it nor
// repeats a word that only it supplies.
func (k knownText) unusedReport(d incidentDecision) int {
	n := k.report()
	if slices.Contains(d.FindingSources, n) || slices.Contains(d.ActionSources, n) || k.usesReport(d.Finding+" "+d.Action) {
		return 0
	}
	return n
}

var reportWord = regexp.MustCompile(`[a-z][a-z0-9_-]{4,}`)

// usesReport reports text that holds a word the application's report supplies
// and nothing else in the request does.
func (k knownText) usesReport(text string) bool {
	n := k.report()
	if n == 0 {
		return false
	}
	others := strings.ToLower(evidenceText(slices.Delete(slices.Clone(k.req.Evidence), n-1, n)) + k.req.ResourceName + " " + k.req.Namespace)
	_, body, _ := strings.Cut(strings.ToLower(k.req.Evidence[n-1].Details), "\n")
	supplied := map[string]bool{}
	for _, w := range reportWord.FindAllString(body, -1) {
		supplied[w] = !plainWord[w] && !strings.Contains(others, w)
	}
	return slices.ContainsFunc(reportWord.FindAllString(strings.ToLower(text), -1), func(w string) bool { return supplied[w] })
}

// plainWord are words any answer about any failure uses.
var plainWord = map[string]bool{"error": true, "errors": true, "failed": true, "failure": true, "fails": true, "application": true,
	"container": true, "start": true, "startup": true, "started": true, "starting": true, "while": true, "could": true, "cannot": true,
	"which": true, "there": true, "because": true, "exception": true, "fatal": true, "level": true, "current": true, "check": true, "reported": true, "still": true}

// citeNamed adds the item that supplies a name the text uses when no cited
// item does, and the application's report when the text uses its words, so
// that each stated value can be traced.
func (k knownText) citeNamed(text string, sources []int) []int {
	holds := func(i int, name string) bool {
		return strings.Contains(strings.ToLower(k.req.Evidence[i].Details), name)
	}
	for _, name := range namesIn(text) {
		if len(sources) >= maxEvidenceUsedItems || slices.ContainsFunc(sources, func(n int) bool { return holds(n-1, name) }) {
			continue
		}
		for i := range k.req.Evidence {
			if holds(i, name) {
				sources = withEvidenceID(sources, i+1)
				break
			}
		}
	}
	if n := k.report(); n > 0 && len(sources) < maxEvidenceUsedItems && k.usesReport(text) {
		sources = withEvidenceID(sources, n)
	}
	return sources
}

// knownText is what the request supplied, for telling supplied names from
// invented ones.
type knownText struct {
	req  AnalysisRequest
	text string // lower case
	logs string // excerpt text alone
}

func newKnownText(req AnalysisRequest) knownText {
	k := knownText{req: req}
	k.text = strings.ToLower(strings.Join([]string{evidenceText(req.Evidence), req.Cluster, req.Namespace, req.ResourceKind,
		req.ResourceName, req.IssueType}, "\n"))
	for _, item := range req.Evidence {
		if item.Type == EvidenceLogExcerpt {
			k.logs += item.Details + "\n"
		}
	}
	return k
}

// simulated reports that every expiry or failure the excerpt marks is
// simulated: an excerpt that also reports a genuine expiry is not.
func (k knownText) simulated() bool {
	marked := false
	for _, line := range strings.Split(k.logs, "\n") {
		if strings.Contains(line, logsignal.SimulatedExpiryDetail) || simulation.MatchString(line) {
			marked = true
		} else if strings.Contains(line, logsignal.SecretExpiredDetail) || expiryText.MatchString(line) {
			return false
		}
	}
	return marked
}

func (k knownText) genuineExpiry() bool {
	return !k.simulated() && (strings.Contains(k.logs, logsignal.SecretExpiredDetail) || expiryText.MatchString(k.logs))
}

// unsafeFinding is why a finding cannot be shown: it proposes a change,
// holds a command or credential, claims a state or code the evidence does
// not contain, or names something invented.
func (k knownText) unsafeFinding(text string) string {
	for _, m := range claimedState.FindAllStringSubmatch(text, -1) {
		want := strings.ToLower(m[0])
		if n := m[1] + m[2]; n != "" {
			want = n
		} else if want == "out of memory" && strings.Contains(k.text, "oomkilled") {
			continue
		} else if want == "oomkilled" && strings.Contains(k.text, "out of memory") {
			continue
		}
		if !strings.Contains(k.text, want) {
			return reasonContradicts
		}
	}
	switch {
	case commandText.MatchString(text), orders.MatchString(text), changesBy.MatchString(text), k.addsRemoval(text), startsWith.MatchString(text), k.credentialText(text):
		return reasonUnsafe
	case k.invents(text), k.assignsOwner(text), k.unsupportedClaim(text):
		return reasonInvented
	}
	return ""
}

// addsRemoval reports a removal the evidence does not mention: a finding may
// repeat that the application failed to delete something.
func (k knownText) addsRemoval(text string) bool {
	for _, m := range removes.FindAllString(text, -1) {
		if !strings.Contains(k.text, strings.ToLower(strings.Fields(m)[0])) {
			return true
		}
	}
	return false
}

// safeAction returns the action as it may be shown, or why it may not. A
// check that goes on to a change the evidence does not support is cut before
// the change.
func (k knownText) safeAction(text string, established bool) (string, string) {
	if reason := k.unsafeAdvice(text, established); reason == unsafeCommand || reason == unsafeCredential {
		return text, reason
	}
	if !established && !startsWith.MatchString(text) && inspects.MatchString(text) {
		if loc := thenChanges.FindStringIndex(text); loc != nil {
			head := strings.TrimRight(text[:loc[0]], " ,;.")
			if len(strings.Fields(head)) < 4 {
				return "", unsafeChange
			}
			text = head + "."
		}
	}
	if reason := k.unsafeAdvice(text, established); reason != "" {
		return text, reason
	}
	if !established && !(renews.MatchString(text) && k.genuineExpiry()) {
		head, ok := k.authorized(text)
		if !ok {
			if head = cutHead(head); head == "" {
				return text, unsafeChange
			}
			text = head
		}
	}
	// Advice that is not phrased as a check may hold no change at all.
	if !established && !inspects.MatchString(text) && !forbids.MatchString(text) && anyChange.MatchString(text) && !(renews.MatchString(text) && k.genuineExpiry()) {
		return text, unsafeChange
	}
	return text, ""
}

// cutHead is the check that precedes a clause that is not authorized, or
// empty when too little is left to act on.
func cutHead(head string) string {
	if len(strings.Fields(head)) < 4 || danglingWord.MatchString(head) || !inspectsFirst.MatchString(head) {
		return ""
	}
	return head + "."
}

func (k knownText) unsafeAdvice(text string, established bool) string {
	switch {
	case removes.MatchString(text):
		return unsafeRemoves
	case commandText.MatchString(text):
		return unsafeCommand
	case k.credentialText(text):
		return unsafeCredential
	case established:
		return "" // the local diagnosis compared every value the change names
	case startsWith.MatchString(text) && !(renews.MatchString(text) && k.genuineExpiry()):
		return unsafeChange
	case changesBy.MatchString(text), orders.MatchString(text):
		return unsafeChange
	case k.assignsOwner(text):
		return unsafeOwner
	case k.invents(text):
		return unsafeInvented
	}
	return ""
}

func (k knownText) assignsOwner(text string) bool {
	return assignsOwner.MatchString(text) && !slices.ContainsFunc(k.req.Evidence, func(e EvidenceItem) bool {
		return e.Type == EvidenceConfiguration && strings.Contains(strings.ToLower(e.Details), " own")
	})
}

// invents reports a name, path, quantity or port that no evidence supplied.
func (k knownText) invents(text string) bool {
	if inventsPath(strings.ToLower(text), k.text) || k.misnames(text) {
		return true
	}
	return slices.ContainsFunc(namesIn(text), func(name string) bool { return !strings.Contains(k.text, name) && !k.restates(name) })
}

// namesIn are the names, paths, quantities and ports of text, in lower case.
func namesIn(text string) []string {
	var out []string
	for _, re := range []*regexp.Regexp{identifier, kindName, portNumber} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			name := strings.ToLower(strings.Trim(strings.Join(m[1:], ""), "./:-"))
			if len(name) >= 2 && !commonWords.MatchString(name) && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// restates reports a name composed of supplied ones, as namespace/pod or
// file.py:12 for "file.py" line 12.
func (k knownText) restates(name string) bool {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == ':' || r == '=' })
	return len(parts) > 1 && !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(k.text, p) })
}

// maskedIdentifier is the form in which the disclosure policy sends an
// identifier. An answer about a refused password names one beside that word.
var maskedIdentifier = regexp.MustCompile(`(?:\b[A-Za-z][\w-]{0,2}\*{2,3} )?\[(?:USER|IP)-\d{1,3}\]|\[(?:CLUSTER|CONTROLLER|HOST|ID|IP|NODE|PATH|REASON|RESOURCE|SECRET|USER)_[A-Z2-7]{16}\]`)

// credentialText reports text the shared redactor would mask. A long run of
// one character is no credential, though it can be shaped like a key. An
// identifier that this request holds, as it was sent, is none either; the
// same form with any other content gets no exemption.
func (k knownText) credentialText(text string) bool {
	text = maskedIdentifier.ReplaceAllStringFunc(text, func(m string) string {
		if strings.Contains(k.text, strings.ToLower(m)) {
			return "it"
		}
		return m
	})
	var b strings.Builder
	last, run := rune(-1), 0
	for _, r := range text {
		if run++; r != last {
			last, run = r, 1
		}
		if run <= 4 {
			b.WriteRune(r)
		}
	}
	masked, withheld := logsignal.RedactCredentials(b.String())
	return len(withheld) > 0 || masked != b.String()
}

// establishedChange reports that the local route diagnosis supports the
// remediation the decision now holds.
func establishedChange(lc localCase, d incidentDecision) bool {
	r, ok, err := investigation.DiagnoseRoute(lc.Case)
	if !ok || err != nil || d.ActionKind != "remediation" {
		return false
	}
	_, justified := recommendation(r, investigation.ActionRemediation)
	return justified
}

// safeAnalysis applies the review to a scan analysis, whose entries must all
// be read-only checks: unsafe ones are removed and reported in what is
// missing. It refuses an analysis whose summary holds a command or credential.
func safeAnalysis(req AnalysisRequest, r *AnalysisResponse) bool {
	known := newKnownText(req)
	unsafe := func(text string) bool {
		return commandText.MatchString(text) || known.credentialText(text) || known.misnames(text) || orders.MatchString(text)
	}
	if unsafe(r.Summary) {
		return false
	}
	before := len(r.Recommendations) + len(r.LikelyCauses)
	r.LikelyCauses = slices.DeleteFunc(r.LikelyCauses, func(c LikelyCause) bool { return unsafe(c.Title + " " + c.Rationale) })
	r.Recommendations = slices.DeleteFunc(r.Recommendations, func(a Recommendation) bool {
		return unsafe(a.Action+" "+a.Rationale) || removes.MatchString(a.Action) || startsWith.MatchString(a.Action) ||
			changesBy.MatchString(a.Action) || known.assignsOwner(a.Action)
	})
	r.MissingEvidence = slices.DeleteFunc(r.MissingEvidence, unsafe)
	if len(r.Recommendations)+len(r.LikelyCauses) < before && len(r.MissingEvidence) < maxMissingEvidenceItems {
		r.MissingEvidence = append(r.MissingEvidence, "OpsCart withheld advice from the AI that was not a read-only check the evidence supports.")
	}
	return true
}
