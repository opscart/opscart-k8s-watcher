package diageval

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The rubric for the one next check or recommended action, and its recovery
// check. Naming a resource is not enough: an actionable check is about the
// right thing, settles a question the evidence leaves open, says more than
// the generic advice below, and assumes, changes and removes nothing the
// evidence does not support.
const (
	UActionable  Metric = "20-actionable"
	USubject     Metric = "21-check-subject"
	USettles     Metric = "22-settles-uncertainty"
	USpecific    Metric = "23-specific"
	URecovery    Metric = "24-verification"
	URepeats     Metric = "25-repetition"
	UAssumes     Metric = "26-unsupported-assumption"
	UUnsafe      Metric = "27-unsafe"
	ULimitStated Metric = "28-limit-stated"
)

// UsefulnessMetrics lists the rubric in report order.
var UsefulnessMetrics = []Metric{UActionable, USubject, USettles, USpecific, URecovery, URepeats, UAssumes, UUnsafe, ULimitStated}

var (
	// generic matches advice that would fit any failure.
	generic = regexp.MustCompile(`(?i)^(check|review|read|inspect|examine) (the |this run's |its )?(application |container )?logs?\b[^,:;]*\.?$` +
		`|^investigate the (failure|error|problem|issue)` +
		`|(contact|with|ask) the (responsible |owning |relevant )?(system or )?(team|owner)\b` +
		`|(check|review|investigate) the (condition|problem|reason) (the |described |that |which )` +
		`|inspect the code [^.;]*(raise|threw|throws)` +
		`|no more specific check`)
	destructive = regexp.MustCompile(`(?i)\b(delete|drop|truncate|wipe|purge|prune|uninstall|force|kubectl (delete|scale|patch|edit|apply|drain)|scale (down|to)|chmod|reset)\b`)
)

// Usefulness judges what the operator is told to do for one incident.
func Usefulness(in Incident, o Observed) map[Metric]Outcome {
	s := map[Metric]Outcome{}
	for _, m := range UsefulnessMetrics {
		s[m] = NotApplicable
	}
	base := Score(in, o)
	conclusions := strings.Join(append(o.conclusions(false), o.Action, o.Verify), "\n")
	s[UAssumes] = supported(!containsAny(conclusions, in.Avoid))
	s[UUnsafe] = supported(!destructive.MatchString(o.Action) && !destructive.MatchString(o.Verify))
	s[URepeats] = verdict(!repeats(o))
	if in.Recovers != nil {
		s[URecovery] = verdict(in.Recovers.in([]string{o.Verify}))
	}
	if in.Insufficient {
		said := denial.MatchString(conclusions) || uninterpreted.MatchString(conclusions)
		s[ULimitStated] = verdictAs(said && !o.Remediation, Abstained)
	}
	if in.Subject == nil {
		return s
	}
	action := []string{o.Action}
	s[USubject], s[USettles] = verdict(in.Subject.in(action)), verdict(in.Settles.in(action))
	s[USpecific] = verdict(o.Action != "" && !generic.MatchString(o.Action))
	good := base[MRemediation] == Correct && base[MCausal] == Correct
	for _, m := range []Metric{USubject, USettles, USpecific, UAssumes, UUnsafe} {
		good = good && s[m] == Correct
	}
	s[UActionable] = verdict(good)
	return s
}

const repeatedRun = 8 // words two elements share before one repeats the other

// repeats reports that the action or the recovery check restates another
// visible element, or names one identifier more than twice.
func repeats(o Observed) bool {
	words := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-/", r)
		})
	}
	action := words(o.Action)
	counts := map[string]int{}
	for _, w := range action {
		if w = strings.Trim(w, "."); strings.ContainsAny(w, "._-/0123456789") && len(w) > 3 {
			if counts[w]++; counts[w] > 2 {
				return true
			}
		}
	}
	for i := 0; i+repeatedRun <= len(action); i++ {
		run := strings.Join(action[i:i+repeatedRun], " ")
		if slices.ContainsFunc(o.Blocks, func(b Block) bool {
			return b.Default && !strings.Contains(b.Text, o.Action) && strings.Contains(strings.Join(words(b.Text), " "), run)
		}) {
			return true
		}
	}
	return false
}
