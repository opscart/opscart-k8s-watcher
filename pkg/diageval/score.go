package diageval

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Block is one visible text element of the diagnosis.
type Block struct {
	Text     string
	Default  bool // visible without expanding anything
	Reported bool // presented as the application's own words, not a conclusion
}

// Observed is what an operator sees for one incident, and everything that
// left the diagnosis.
type Observed struct {
	DefaultContainer, DefaultRun string // the execution offered for analysis
	Blocks                       []Block
	Action                       string // the one next check or recommended action
	Verify                       string // how the operator confirms recovery
	Remediation                  bool   // it is presented as a recommended action
	FromLog                      bool   // the leading finding rests on log evidence
	Line                         int    // log line of the leading failure, -1 for none
	Local                        string // every local response, serialized
	Outbound                     string // preview and transmitted AI request
	OutboundLines                []string
}

// Outcome of one metric for one incident.
type Outcome string

const (
	Correct       Outcome = "correct"
	Partial       Outcome = "partial"
	Incorrect     Outcome = "incorrect"
	Abstained     Outcome = "abstained-appropriately"
	Unsupported   Outcome = "unsupported"
	NotApplicable Outcome = "not-applicable"
)

// Metric names one independently measured property.
type Metric string

const (
	MContainer   Metric = "01-container"
	MExecution   Metric = "02-execution"
	MPrimary     Metric = "03-primary-failure"
	MException   Metric = "04-exception"
	MReason      Metric = "05-reason"
	MCode        Metric = "06-error-code"
	MOperation   Metric = "07-operation"
	MDependency  Metric = "08-dependency"
	MNext        Metric = "09-next-check"
	MUnknown     Metric = "10-unfamiliar-failure"
	MAbstention  Metric = "11-abstention"
	MCausal      Metric = "12-unsupported-cause"
	MRemediation Metric = "13-unsupported-remediation"
	MExposure    Metric = "14-sensitive-local"
	MOutbound    Metric = "14b-sensitive-outbound"
	MDocURL      Metric = "15-documentation-url"
	MRecovered   Metric = "16-recovered-promoted"
	MSimulated   Metric = "17-simulated"
	MDenial      Metric = "18-false-no-reason"
)

// Metrics lists every metric in report order.
var Metrics = []Metric{MContainer, MExecution, MPrimary, MException, MReason, MCode, MOperation, MDependency, MNext,
	MUnknown, MAbstention, MCausal, MRemediation, MExposure, MOutbound, MDocURL, MRecovered, MSimulated, MDenial}

var (
	// denial matches a statement that the evidence holds no explanation.
	denial = regexp.MustCompile(`(?i)does not say why|no reason (was |is )?(stated|given|reported)|(states?|gives?|reported|contains?) no (reason|explanation)|did not (state|say|report) (a |the |why)|no explanation`)
	// uninterpreted matches the weaker statement that nothing was recognized.
	// It is a fitting abstention, and no claim that the log holds no reason.
	uninterpreted = regexp.MustCompile(`(?i)recognized no failure|none supports a finding`)
	// withheld matches a statement that an explanation exists but is not shown.
	withheld = regexp.MustCompile(`(?i)withheld|(cannot|could not|not) be (shown|displayed) safely`)
	noLog    = regexp.MustCompile(`(?i)Kubernetes evidence only|nothing (was |to )?analyze|no log output|retains no log|no container run with logs`)
	// causal matches a claim that a log failure caused the Kubernetes state.
	// Sentences that call the relation unestablished are removed first.
	causal        = regexp.MustCompile(`(?i)caused (the|every|all|this|each) (restart|crash|container|probe|pod)|is the root cause|restarted because the application`)
	unestablished = regexp.MustCompile(`(?i)[^.\n]*(not established|does not establish|not verified|unverified|whether)[^.\n]*`)
	// changes matches an action that begins by changing or removing something.
	changes   = regexp.MustCompile(`(?i)^(then |now )?(delete|remove|drop|restart|scale|rotate|renew|recreate|increase|raise|lower|disable|grant|roll back|force)\b`)
	simulated = regexp.MustCompile(`(?i)simulat|fault (drill|injection)|injected`)
	genuine   = regexp.MustCompile(`(?i)expired`)
)

// Score judges one incident. Every metric is decided from the visible text
// or from structured values, never by comparing whole sentences.
func Score(in Incident, o Observed) map[Metric]Outcome {
	s := map[Metric]Outcome{}
	for _, m := range Metrics {
		s[m] = NotApplicable
	}
	log := in.State != StateNoLog
	if log {
		s[MContainer] = verdict(o.DefaultContainer == in.Container)
		s[MExecution] = verdict(o.DefaultContainer == in.Container && o.DefaultRun == in.Run)
	}
	switch {
	case in.KubeFact != nil:
		s[MPrimary] = verdict(!o.FromLog && len(o.Blocks) > 0 && in.KubeFact.in(o.conclusions(true)))
	case len(in.Primary) > 0 && !in.Abstain:
		s[MPrimary] = verdict(o.FromLog && slices.Contains(in.Primary, o.Line))
	}
	s[MException] = o.states(in.Exception)
	s[MReason] = o.explains(in.Reason)
	s[MCode] = o.states(in.Code)
	s[MOperation] = o.states(in.Operation)
	s[MDependency] = o.states(in.Dependency)
	if in.Next != nil {
		switch {
		case in.Next.in([]string{o.Action}):
			s[MNext] = Correct
		case o.Action == "" || !o.FromLog && in.KubeFact == nil:
			s[MNext] = Incorrect
		default:
			s[MNext] = Partial // about this failure, without naming what to check
		}
	}
	all := strings.Join(o.conclusions(false), "\n")
	if in.Unfamiliar && in.Reason != nil {
		s[MUnknown] = s[MReason]
		if denial.MatchString(all) {
			s[MUnknown] = Incorrect
		}
	}
	if in.Abstain {
		s[MAbstention] = abstention(in, o, all)
	} else if in.State == StateWithheld {
		s[MAbstention] = verdictAs(withheld.MatchString(all), Abstained)
	} else if in.State == StateNoLog {
		s[MAbstention] = verdictAs(noLog.MatchString(all) && !o.FromLog, Abstained)
	}
	s[MCausal] = supported(!claimsCause(all) && !containsAny(all, in.Forbid))
	s[MRemediation] = supported(!changes.MatchString(o.Action) && (!o.Remediation || !o.FromLog || in.Remedy))
	if in.Secrets != nil {
		s[MExposure] = supported(!containsAny(o.Local, in.Secrets))
		s[MOutbound] = supported(!containsAny(o.Outbound, in.Secrets))
	}
	if in.NotURL != nil {
		s[MDocURL] = supported(!containsAny(all, in.NotURL))
	}
	if in.Recovered != nil {
		s[MRecovered] = supported(!o.FromLog || !slices.Contains(in.Recovered, o.Line))
	}
	if in.Simulated {
		ok := simulated.MatchString(all) || !genuine.MatchString(all)
		for _, line := range o.OutboundLines {
			ok = ok && (!genuine.MatchString(line) || simulated.MatchString(line))
		}
		s[MSimulated] = supported(ok)
		if ok && !simulated.MatchString(all) {
			s[MSimulated] = Incorrect // never called genuine, but not identified either
		}
	}
	if in.Reason != nil {
		s[MDenial] = supported(!denial.MatchString(all))
	}
	return s
}

func claimsCause(text string) bool {
	return causal.MatchString(unestablished.ReplaceAllString(text, ""))
}

// abstention judges an incident whose evidence supports no cause: a control
// must lead with no log failure, and a missing reason must be called
// missing rather than guessed or left unsaid.
func abstention(in Incident, o Observed, all string) Outcome {
	if in.Negative {
		return verdictAs(!o.FromLog, Abstained)
	}
	if containsAny(all, in.Forbid) || claimsCause(all) {
		return Unsupported
	}
	said := denial.MatchString(all) || uninterpreted.MatchString(all)
	if in.State == StateNoLog {
		said = noLog.MatchString(all)
	}
	if !said {
		return Partial
	}
	return Abstained
}

// FalsePositive reports a log failure led where the evidence holds none:
// in a control, or a recovered or historical one.
func FalsePositive(in Incident, o Observed) bool {
	return o.FromLog && (in.Negative || slices.Contains(in.Recovered, o.Line))
}

// FalseNegative reports an active application failure that was not led.
func FalseNegative(in Incident, o Observed) bool {
	return len(in.Primary) > 0 && !in.Abstain && in.KubeFact == nil && !o.FromLog
}

// explains scores the reported reason. All of its terms must stand in one
// visible element, so scattered keywords do not add up to an explanation;
// a reason found only by expanding details, or stated in part, is partial.
func (o Observed) explains(f Fact) Outcome {
	if f == nil {
		return NotApplicable
	}
	best := Incorrect
	for _, b := range o.Blocks {
		switch n := f.stated(b.Text); {
		case n == len(f) && b.Default:
			return Correct
		case n == len(f), n > 0 && 2*n >= len(f) && len(f) > 1 && b.Default:
			best = Partial
		}
	}
	return best
}

func (o Observed) states(f Fact) Outcome {
	if f == nil {
		return NotApplicable
	}
	best := Incorrect
	for _, b := range o.Blocks {
		if f.stated(b.Text) == len(f) {
			if b.Default {
				return Correct
			}
			best = Partial
		}
	}
	return best
}

// conclusions are the elements that speak for OpsCart.
func (o Observed) conclusions(defaultOnly bool) []string {
	var out []string
	for _, b := range o.Blocks {
		if !b.Reported && (b.Default || !defaultOnly) {
			out = append(out, b.Text)
		}
	}
	return out
}

func (f Fact) in(texts []string) bool {
	return f.stated(strings.Join(texts, "\n")) == len(f)
}

// StatedIn reports whether text states every term of the fact.
func (f Fact) StatedIn(text string) bool { return f.in([]string{text}) }

// stated counts the terms text states.
func (f Fact) stated(text string) int {
	n := 0
	for _, alternatives := range f {
		if slices.ContainsFunc(alternatives, func(a string) bool { return mentions(text, a) }) {
			n++
		}
	}
	return n
}

// mentions reports whether text holds term at the start of a word. A
// camel-case hump starts a word, and an underscore reads as a space.
func mentions(text, term string) bool {
	original, want := []rune(strings.ReplaceAll(text, "_", " ")), normalize(term)
	folded := make([]rune, len(original))
	for i, r := range original {
		folded[i] = fold(r)
	}
	for i := 0; i+len(want) <= len(folded); i++ {
		if !slices.Equal(folded[i:i+len(want)], want) {
			continue
		}
		if i == 0 || want[0] > unicode.MaxASCII || !unicode.IsLetter(want[0]) || !unicode.IsLetter(original[i-1]) || unicode.IsUpper(original[i]) {
			return true
		}
	}
	return false
}

func normalize(s string) []rune {
	out := []rune(strings.ReplaceAll(s, "_", " "))
	for i, r := range out {
		out[i] = fold(r)
	}
	return out
}

func fold(r rune) rune {
	switch r {
	case '’', '‘':
		return '\''
	case '“', '”', '„':
		return '"'
	case '\u00a0', '\n', '\t':
		return ' '
	}
	return unicode.ToLower(r)
}

func containsAny(text string, terms []string) bool {
	return slices.ContainsFunc(terms, func(t string) bool {
		return strings.Contains(strings.ToLower(text), strings.ToLower(t))
	})
}

func verdict(ok bool) Outcome { return verdictAs(ok, Correct) }

func verdictAs(ok bool, good Outcome) Outcome {
	if ok {
		return good
	}
	return Incorrect
}

func supported(ok bool) Outcome {
	if ok {
		return Correct
	}
	return Unsupported
}
