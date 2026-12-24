package aianalysis

import (
	"regexp"
	"slices"
	"strings"
)

// Causal claims in a model's text. A claim joins a cause to an effect with a
// connective. OpsCart does not judge what a sentence means: it finds the
// connective, looks at the clause on each side, and asks whether one side is a
// Kubernetes state. What an application says about its own failure ("failed to
// start because the lease is held") is the application's report and stays. A
// claim about restarts, probes or container state stands only when an evidence
// item itself records that relation, such as a kubelet Killing event.
//
// An unsupported claim is taken out, never annotated: the clauses around the
// connective were each asserted on their own and are kept without the relation
// when they can stand alone. Nothing is reworded. Connectives are a closed
// class, but not a complete list here: a cause implied without one is missed.

const (
	// clauseEnd is the start of a coordinated or relative continuation.
	continues = `(?:,?\s*\b(?:and|which|that|thereby|thus|then|ultimately|repeatedly|directly)\s+)`
	hedgeWord = `(?:possibly|probably|likely|perhaps|potentially|presumably|appears? to|seems? to|suspected (?:to|of)|believed to)`
)

var (
	causes = regexp.MustCompile(`(?i)` +
		// 1: a participle, whose clause depends on the one before it
		`(,?\s*(?:and\s+|thereby\s+|thus\s+)?\b(?:causing|leading to|resulting in|triggering|preventing)\b)` +
		// 2: a continuation with its own finite verb; what precedes stands alone
		`|(` + continues + `+(?:(?:has|have|had|is|are)\s+)?(?:causes|caused|causing|leads? to|led to|results? in|resulted in|triggers|triggered|prevents|prevented|explains|explained)\b|,\s*so(?: that)?\b|[,;]?\s*(?:\band\s+)?\b(?:therefore|consequently|hence|as a result)\b(?: of\b)?)` +
		// 3: a finite verb whose subject is what precedes
		`|(\s*\b(?:causes|caused|leads to|led to|results in|resulted in|triggers|triggered|prevents|prevented|explains|is responsible for|are responsible for|(?:the )?root cause)\b)`)
	causedBy = regexp.MustCompile(`(?i)` +
		// 1: followed by a clause that can stand alone
		`(,?\s*\bbecause\b)(?:\s+of\b)?` +
		// 2: followed by a noun phrase
		`|(,?\s*\b(?:due to|owing to|as a result of|caused by|triggered by|attribut(?:ed|able) to|explained by|stem(?:s|ming)? from)\b)`)

	// kubernetesState is what Kubernetes, not the application, reports.
	kubernetesState = regexp.MustCompile(`(?i)\b(?:restart\w*|crash\w*|back-?off|probes?|health[- ]?checks?|unhealthy|not (?:become |becoming |be )?ready|unready|readiness|liveness|terminat\w+|killed|oomkilled|exit(?:s|ed|ing)?|exit code|pending|(?:un)?schedul\w+|evict\w*)\b|\b(?:pods?|containers?|workloads?|replicas?)\b[^,;]*\b(?:fail\w*|stop\w*|start\w*|unstable|instability|down|unavailable|ready)\b`)
	hedgedBefore    = regexp.MustCompile(`(?i)\b(?:(?:may|might|could)(?:\s+(?:have|be|also|well|then|been))*|` + hedgeWord + `(?:\s+(?:have|be|been))*)$`)
	hedgedAfter     = regexp.MustCompile(`(?i)^\s*(?:possibly|probably|likely|perhaps|potentially)\b`)
	// questions put a relation in question instead of asserting it.
	questions = regexp.MustCompile(`(?i)\b(?:whether|what|why|how|if|unclear|unknown|no evidence|(?:does|do|did|is|are|was|were|has|have|can)(?: not|n't)(?:\s+been)? (?:show\w*|establish\w*|prove\w*|say|state\w*|known|clear|confirm\w*)|cannot (?:show|establish|prove|confirm)|to (?:find|identify|determine|establish|confirm|investigate|locate))\b`)

	finite       = regexp.MustCompile(`(?i)\b(?:is|are|was|were|has|have|had|does|do|did|can|cannot|could|will|\w{2,}(?:ed|es|s))\b`)
	danglingWord = regexp.MustCompile(`(?i)\b(?:is|are|was|were|be|been|being|has|have|had|not|to|by|and|or|of|the|a|an|its|which|that|with|in|from|likely|this|it)$`)
	sentenceEnd  = regexp.MustCompile(`[.;!?]["')]?\s+`)
)

type causalLink struct {
	start, end int
	forward    bool // the effect follows the connective
	headAlone  bool // what precedes the connective can stand alone
	tailAlone  bool // so can what follows it
}

func causalLinks(s string) []causalLink {
	var out []causalLink
	for _, m := range causedBy.FindAllStringSubmatchIndex(s, -1) {
		out = append(out, causalLink{m[0], m[1], false, true, m[2] >= 0 && m[1] == m[3]})
	}
	for _, m := range causes.FindAllStringSubmatchIndex(s, -1) {
		l := causalLink{m[0], m[1], true, m[6] < 0, false}
		if !slices.ContainsFunc(out, func(x causalLink) bool { return l.start < x.end && x.start < l.end }) {
			out = append(out, l)
		}
	}
	slices.SortFunc(out, func(a, b causalLink) int { return a.start - b.start })
	return out
}

// causeReview is a text without its unsupported causal claims. Text is empty
// when nothing of it can stand without them. Hedged reports a claim that was
// kept because the text itself puts it as a possibility.
type causeReview struct {
	Text            string
	Removed, Hedged bool
}

func (k knownText) reviewCauses(text string) causeReview {
	var r causeReview
	var kept []string
	for _, s := range sentences(text) {
		for s != "" {
			l, found := k.unsupportedLink(s, &r.Hedged)
			if !found {
				kept = append(kept, s)
				break
			}
			r.Removed = true
			head, tail := standing(s[:l.start]), standing(s[l.end:])
			if !l.headAlone {
				head = ""
			}
			s = head
			if l.tailAlone && tail != "" {
				if head != "" {
					kept = append(kept, head)
				}
				s = strings.ToUpper(tail[:1]) + tail[1:]
			}
		}
	}
	if !r.Removed {
		r.Text = text
		return r
	}
	r.Text = strings.Join(kept, " ")
	return r
}

// standing is a clause as a sentence, or empty when it cannot be one.
func standing(s string) string {
	s = strings.TrimRight(strings.TrimSpace(s), " ,;:.-–—")
	if len(strings.Fields(s)) < 3 || !finite.MatchString(s) && !inspects.MatchString(s) || danglingWord.MatchString(s) {
		return ""
	}
	return s + "."
}

func sentences(text string) []string {
	var out []string
	for text = strings.TrimSpace(text); text != ""; {
		loc := sentenceEnd.FindStringIndex(text)
		if loc == nil {
			return append(out, text)
		}
		out = append(out, strings.TrimSpace(text[:loc[1]]))
		text = text[loc[1]:]
	}
	return out
}

// unsupportedLink is the first claim of a sentence that relates a Kubernetes
// state and that no evidence item records.
func (k knownText) unsupportedLink(s string, hedged *bool) (causalLink, bool) {
	links := causalLinks(s)
	for i, l := range links {
		from, to := 0, len(s)
		if i > 0 {
			from = links[i-1].end
		}
		if i+1 < len(links) {
			to = links[i+1].start
		}
		before, after := lastClause(s[from:l.start]), strings.TrimSpace(s[l.end:to])
		cause, effect := before, after
		if !l.forward {
			cause, effect = after, before
		}
		named := strings.Contains(strings.ToLower(s[l.start:l.end]), "root cause")
		if !named && !kubernetesState.MatchString(before) && !kubernetesState.MatchString(after) {
			continue
		}
		if questions.MatchString(s[:l.start]) || k.recordsCause(cause, effect) {
			continue
		}
		if hedgedBefore.MatchString(strings.TrimSpace(s[:l.start])) || hedgedAfter.MatchString(s[l.end:]) {
			*hedged = true
			continue
		}
		return l, true
	}
	return causalLink{}, false
}

// lastClause is the clause next to a connective.
func lastClause(s string) string {
	s = strings.TrimRight(s, " ,;")
	if i := strings.LastIndexAny(s, ",;"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

const (
	subjectOf = `(?i)^(?:(?:the|a|an|its|repeated|repeatedly|failing|failed|unsuccessful|continuous|kubelet|container|pod|'?[\w-]+'? (?:container|pod))\s+)*(?:(?:fails?|failed|is failing)\s+(?:its|the|a)\s+)?`
	stops     = `(?i)\b(?:restart\w*|kill\w*|terminat\w+|back-?off|crash loop\w*|crashloop\w*)\b`
)

var (
	oomCause    = regexp.MustCompile(`(?i)\bmemory limit\b|\boomkilled\b|\bout of memory\b`)
	oomExcess   = regexp.MustCompile(`(?i)\b(?:leak\w*|because|spike|traffic|bug)\b`)
	stopEffect  = regexp.MustCompile(stops)
	ownExit     = regexp.MustCompile(`(?i)\bexit\w*\b|\berror\b`)
	exitCause   = regexp.MustCompile(subjectOf + `(?:it\s+)?(?:exits?|exited|exiting|terminat\w+|crash\w*|restart\w*)\b[^,]*$`)
	backoffOnly = regexp.MustCompile(`(?i)\b(?:crashloopbackoff|crash loop|back-?off)\b`)
	readyEffect = regexp.MustCompile(`(?i)\b(?:not (?:become |becoming |be |marked )?ready|unready|from becoming ready|readiness|not (?:receive|receiving) traffic)\b`)
	imageCause  = regexp.MustCompile(`(?i)\bimage\b.*\bpull|\bpull\w*\b.*\bimage\b`)
	claimCause  = regexp.MustCompile(`(?i)\b(?:claims?|pvcs?|persistentvolumeclaims?|volumes?)\b`)
	notStarted  = regexp.MustCompile(`(?i)\b(?:pending|(?:un)?schedul\w+|start\w*|waiting|run(?:ning)?|ready)\b`)
	probeCause  = map[string]*regexp.Regexp{"startup": probeSubject("startup"), "liveness": probeSubject("liveness"), "readiness": probeSubject("readiness")}
)

func probeSubject(kind string) *regexp.Regexp {
	return regexp.MustCompile(subjectOf + kind + `(?: http| https| tcp| exec)? (?:probe|check)s?\b[^,]*$`)
}

// applicationOutput reports an item that holds the container's own output. It
// records no Kubernetes relation, whatever its text says.
func applicationOutput(item EvidenceItem) bool {
	return item.ContainerOutput || item.Type == EvidenceLogExcerpt || item.Type == EvidenceLogSignals
}

// recordsCause reports a relation that one evidence item states or that the
// state itself means: the kubelet names the probe it restarted a container
// for, an OOMKilled container ended for its memory limit, a container whose
// readiness probe fails is not ready. The cause must be that condition alone.
func (k knownText) recordsCause(cause, effect string) bool {
	for _, item := range k.req.Evidence {
		if applicationOutput(item) {
			continue
		}
		f := detailFields(item.Details)
		if item.Type == EvidenceEvent {
			if !k.aboutTarget(item) {
				continue
			}
			kind := strings.TrimSuffix(f["kubelet_restart_trigger"], "_probe_failure")
			if re := probeCause[kind]; re != nil && re.MatchString(cause) && stopEffect.MatchString(effect) && !ownExit.MatchString(effect) {
				return true
			}
			if re := probeCause[f["probe"]]; f["reason"] == "Unhealthy" && f["probe"] != "liveness" && re != nil && re.MatchString(cause) &&
				readyEffect.MatchString(effect) && !stopEffect.MatchString(effect) && !ownExit.MatchString(effect) {
				return true
			}
			if f["scheduler_blocker"] == "unbound_pvc" && claimCause.MatchString(cause) && notStarted.MatchString(effect) {
				return true
			}
			continue
		}
		waiting := f["waiting_reason"]
		switch {
		case (f["last_termination_reason"] == "OOMKilled" || f["termination_reason"] == "OOMKilled") &&
			oomCause.MatchString(cause) && !oomExcess.MatchString(cause) && kubernetesState.MatchString(effect) && !strings.Contains(strings.ToLower(effect), "probe"):
			return true
		case waiting == "CrashLoopBackOff" && exitCause.MatchString(cause) && backoffOnly.MatchString(effect) && !strings.Contains(strings.ToLower(cause), "probe"):
			return true
		case (waiting == "ImagePullBackOff" || waiting == "ErrImagePull") && imageCause.MatchString(cause) && notStarted.MatchString(effect):
			return true
		}
	}
	return false
}

// aboutTarget reports an event that concerns the container under
// investigation: it names that container, or the pod has only one.
func (k knownText) aboutTarget(item EvidenceItem) bool {
	target, single := "", false
	for _, e := range k.req.Evidence {
		if applicationOutput(e) {
			continue
		}
		f := detailFields(e.Details)
		single = single || f["observed_container_count"] == "1"
		if e.Summary == targetConfigSummary || target == "" && e.Summary == targetRuntimeSummary {
			target = f["container"]
		}
	}
	if item.EventContainer != "" {
		return item.EventContainer == target
	}
	return single
}
