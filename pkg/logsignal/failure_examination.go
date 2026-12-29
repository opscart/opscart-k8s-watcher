package logsignal

import (
	"regexp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Examination is one read whose failures are known and not yet presented.
// Between the two a caller relates the reads of one log (Relate) and selects
// among everything they kept (Candidates), so that what is presented follows
// the decision and never limits it. It holds the text of the reports it kept
// and is discarded with the analysis; only Present lets any of it out, through
// the sanitizer.
type Examination struct {
	read     Read
	x        extraction
	requests *requestGroups
	records  []RecordRef // of every line
	lines    []logLine
	reading  Reading // what does not depend on the selection
	unread   int
}

// Candidates are every failure kept, in the order Present takes their indexes.
func (e *Examination) Candidates(segment int) []investigation.FailureCandidate {
	names := e.x.groups.names
	var out []investigation.FailureCandidate
	for _, f := range slices.Concat(e.x.kept, e.x.withheld) {
		cond, _ := f.condition()
		host := ""
		if f.pattern != 0 {
			host, _ = failingHost(f.selected)
		}
		own := names.failureIdentity(f, host)
		id := names.of(e.x.run, own)
		out = append(out, investigation.FailureCandidate{Segment: segment, First: f.first, Last: f.end - 1, Count: f.count,
			Condition: cond, Phase: f.phase, Disposition: f.disposition, Recovery: f.recovery,
			Exception: f.exception, Outer: f.outer, Inner: f.inner, Code: f.code,
			Dependency: uint32(id.Dependency), Port: id.Port, Operation: uint32(id.Operation), Scope: uint32(id.Scope),
			Work: uint32(names.token(names.workOf(f))), Statement: uint32(names.token(names.hash(f.selected))), Chain: names.statements(f),
			Vague: f.vague && !f.unlabelled, Unexplained: !f.saysWhy(), Warning: f.warning, Unmarked: f.unmarked, Repeated: f.repeated, Open: f.open, Near: f.near, Uncaught: f.uncaught,
			Terminal: f.terminal, Closing: f.unlabelled, Bare: !f.saysWhy() && !strings.Contains(f.operation, "_"),
			Continued: f.continued || e.x.outlived, Accompanied: f.accompanied, Blocked: f.blocked,
			Contradicted: f.contradicted, Key: f.missingVariable()})
	}
	e.restate(out)
	return out
}

// statements are the messages of the exceptions f was raised through, by which
// another report is known to be of the same chain and not only of its type.
func (n *Identities) statements(f failure) []uint32 {
	if f.outer == "" && f.inner == "" {
		return nil
	}
	var out []uint32
	for _, text := range f.context {
		if text != "" {
			out = append(out, uint32(n.token(n.hash(text))))
		}
	}
	return out
}

// restate finds the reports that give no reason of their own and quote the
// error code of another one.
func (e *Examination) restate(out []investigation.FailureCandidate) {
	var codes []string
	for _, c := range out {
		if len(c.Code) >= minRestated && c.Condition != investigation.ConditionNone && !slices.Contains(codes, c.Code) && len(codes) < maxRestated {
			codes = append(codes, c.Code)
		}
	}
	for i := range out {
		if c := &out[i]; c.Code == "" && c.Exception == "" && c.Condition == investigation.ConditionNone {
			said := e.candidate(i).selected
			if at := slices.IndexFunc(codes, func(code string) bool { return strings.Contains(said, code) }); at >= 0 {
				c.Code, c.Restates = codes[at], true
			}
		}
	}
}

// Bounds of the error codes looked for in other reports: how many, and how
// long one must be not to turn up by chance.
const (
	maxRestated = 16
	minRestated = 6
)

// reasonClause is where a sentence goes on to say why.
var reasonClause = regexp.MustCompile(`(?i)[:;] ?\S|\b(?:because|due to|since|as)\b| [-—–] |, `)

// saysWhy reports that the report gives a reason beside what failed. Whether
// the reason is one the reader recognizes does not matter.
func (f failure) saysWhy() bool {
	cond, _ := f.condition()
	return cond != investigation.ConditionNone || f.exception != "" || f.code != "" || f.stated != "" || f.unlabelled ||
		slices.ContainsFunc(append([]string{f.selected, f.wrapper}, f.context...), reasonClause.MatchString)
}

// missingVariable is the environment variable the runtime says is missing.
func (f failure) missingVariable() string {
	if f.lookup == "" {
		return ""
	}
	return f.variable
}
