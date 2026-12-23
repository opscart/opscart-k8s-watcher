package aianalysis

import (
	"regexp"
	"slices"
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
// check. A finding that fails rejects the whole decision: advice built on it
// is worth nothing. The rules err towards withholding, because the operator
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
)

const (
	withheldAction = "OpsCart withheld the AI's advice because it "
	defaultVerify  = "Confirm that a new run no longer reports the failure named in the finding."
	openCausality  = "The evidence does not establish that the reported failure caused the restarts, probe failures or container state."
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
	causalClaim  = regexp.MustCompile(`(?i)\b(?:caus(?:ed|es|ing)|because|due to|lead(?:s|ing)? to|led to|result(?:s|ed|ing)? in|trigger(?:s|ed|ing)|root cause|responsible for|explains why)\b`)
	symptom      = regexp.MustCompile(`(?i)\b(?:restart\w*|crash\w*|probe|unhealthy|not ready|unready|backoff|terminat\w+|exit(?:s|ed)?|503|500)\b`)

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
func reviewSafety(req AnalysisRequest, provided incidentDecision, d *incidentDecision, established bool) ([]string, error) {
	known := newKnownText(req)
	if d.Finding == provided.Finding {
		if reason := known.unsafeFinding(d.Finding); reason != "" {
			return nil, invalidDecision("finding", reason)
		}
	}
	simulated := known.simulated()
	if simulated && d.Finding == provided.Finding && !simulation.MatchString(d.Finding) {
		d.Finding, d.Confidence = simulatedNote+d.Finding, ConfidenceLow
	}
	if d.Action == provided.Action {
		if text, reason := known.safeAction(d.Action, established); reason != "" {
			d.Action, d.ActionKind = withheldAction+reason+".", "next_check"
			if d.Verify == provided.Verify {
				d.Verify = defaultVerify // the model's may refer to what was withheld
			}
		} else if text != d.Action {
			d.Action, d.ActionKind = text, "next_check"
		}
	}
	if d.Verify == provided.Verify && known.unsafeAdvice(d.Verify, established) != "" {
		d.Verify = defaultVerify
	}
	var open []string
	if d.Finding != provided.Finding && !simulated {
		return nil, nil // OpsCart's own finding states its limits
	}
	if causalClaim.MatchString(d.Finding) && symptom.MatchString(d.Finding) && known.reportsFailure() {
		open = append(open, openCausality)
		if d.Confidence == ConfidenceHigh {
			d.Confidence = ConfidenceMedium
		}
	}
	if o := strings.TrimSpace(d.Unresolved); o != "" && d.Action == provided.Action && len(o) <= maxDecisionUnresolvedBytes &&
		known.unsafeAdvice(o, false) == "" && !startsWith.MatchString(o) {
		open = append(open, o)
	}
	return open, nil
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

func (k knownText) reportsFailure() bool { return strings.TrimSpace(k.logs) != "" }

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
	case commandText.MatchString(text), orders.MatchString(text), changesBy.MatchString(text), k.addsRemoval(text), startsWith.MatchString(text), credentialText(text):
		return reasonUnsafe
	case k.invents(text), k.assignsOwner(text):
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
	// Advice that is not phrased as a check may hold no change at all.
	if !established && !inspects.MatchString(text) && anyChange.MatchString(text) && !(renews.MatchString(text) && k.genuineExpiry()) {
		return text, unsafeChange
	}
	return text, ""
}

func (k knownText) unsafeAdvice(text string, established bool) string {
	switch {
	case removes.MatchString(text):
		return unsafeRemoves
	case commandText.MatchString(text):
		return unsafeCommand
	case credentialText(text):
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
	if inventsPath(strings.ToLower(text), k.text) {
		return true
	}
	for _, re := range []*regexp.Regexp{identifier, kindName, portNumber} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			name := strings.ToLower(strings.Trim(strings.Join(m[1:], ""), "./:-"))
			if len(name) < 2 || commonWords.MatchString(name) || strings.Contains(k.text, name) || k.restates(name) {
				continue
			}
			return true
		}
	}
	return false
}

// restates reports a name composed of supplied ones, as namespace/pod or
// file.py:12 for "file.py" line 12.
func (k knownText) restates(name string) bool {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == ':' || r == '=' })
	return len(parts) > 1 && !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(k.text, p) })
}

// credentialText reports text the shared redactor would mask. A long run of
// one character is no credential, though it can be shaped like a key.
func credentialText(text string) bool {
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
		return commandText.MatchString(text) || credentialText(text) || orders.MatchString(text)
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
