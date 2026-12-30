package logsignal

import (
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Where the failures of a read stand. A caller that shares log lines selects
// them by these positions and applies its own disclosure rules to the lines
// as they are in the log: nothing here carries text or a derived value.

// Standing is what a selection made of the failure a report belongs to.
type Standing int

const (
	StandingOpen  Standing = iota // it may matter; nothing prefers it
	StandingLead                  // the selection cites it: alone, or as one of several it does not decide between
	StandingAside                 // not cited, and a later success concerns it, it was handled, or it is a drill or part of the shutdown
)

// Report is the position of one report, as line indexes from 0.
type Report struct {
	First, Last int
	Standing    Standing
	Again       bool // another report of the same failure stands for it
	Marked      bool // its record or the runtime marks it as an error
	Repeated    bool // a failed request of a kind that kept failing
	failure     int  // the candidate it belongs to, -1 for none that was kept
}

// reportSpan is a report that was read as a failure.
type reportSpan struct {
	first, last int
	pattern     uint64
}

// ErrorRecord reports a log line that declares itself an error, wherever its
// logger puts the level.
func ErrorRecord(line string) bool { return reportSeverity(plain(line)) == severityError }

// Reports locates every failure report and failed request, in line order. s
// is the selection among all of e's candidates.
func (e *Examination) Reports(candidates []investigation.FailureCandidate, s investigation.Selected) []Report {
	lead := s.Result == investigation.SelectionSelected || s.Result == investigation.SelectionAmbiguous
	standing := make([]Standing, len(candidates))
	owner := map[uint64]int{}
	var out []Report
	for i, c := range candidates {
		cited := slices.Contains(s.Cited, i)
		switch {
		case cited && lead:
			standing[i] = StandingLead
		case !lead && e.read.Ending == EndingFailed && c.Exception != "" && c.Disposition == investigation.DispositionHandled:
			// Nothing else accounts for the end of the run. The exception may be
			// what ended it, printed right after an unrelated record that
			// ignores its own error.
		case !cited && (c.Recovery == investigation.RecoveryRecovered || c.Near || c.Disposition != investigation.DispositionNone || c.Phase == investigation.PhaseShutdown):
			standing[i] = StandingAside
		}
		if f := e.candidate(i); f.pattern != 0 {
			owner[f.pattern] = i
		} else {
			last := f.first // of a repeated operation, whose reports lie apart
			if f.unlabelled {
				last = f.end - 1
			}
			out = append(out, Report{First: f.first, Last: last, Standing: standing[i], failure: i})
		}
	}
	first := map[int]int{} // of a failure, its report in out
	for _, span := range e.x.spans {
		i, kept := owner[span.pattern]
		if !kept {
			out = append(out, Report{First: span.first, Last: span.last, Marked: true, failure: -1})
			continue
		}
		r := Report{First: span.first, Last: span.last, Standing: standing[i], Marked: !candidates[i].Warning, failure: i}
		if at, seen := first[i]; seen {
			r.Again = true
			// The first report that says why it failed stands for the failure.
			if stated := e.candidate(i).stated; stated != "" && !e.says(out[at], stated) && e.says(r, stated) {
				out[at].Again, r.Again = true, false
				first[i] = len(out)
			}
		} else {
			first[i] = len(out)
		}
		out = append(out, r)
	}
	for _, req := range e.requests.candidates() {
		kind := e.requests.kinds[requestKindOf(req.o)]
		out = append(out, Report{First: req.line, Last: req.line, Repeated: kind != nil && kind.count >= repeatedShape, failure: -1})
	}
	slices.SortStableFunc(out, func(a, b Report) int { return a.First - b.First })
	return out
}

// Of reports whether r is of the candidate with that index.
func (r Report) Of(candidate int) bool { return r.failure == candidate }

const statementStart = 60 // bytes of a message by which its line is known

// says reports whether a line of r holds the start of message.
func (e *Examination) says(r Report, message string) bool {
	start := oneLine(message)
	start = start[:min(len(start), statementStart)]
	for i := r.First; i <= r.Last; i++ {
		if strings.Contains(oneLine(e.lines[i].text), start) {
			return true
		}
	}
	return false
}

// Stated are the lines of r that say what failed: its first, the exceptions
// it names and the lines its message was read from.
func (e *Examination) Stated(r Report) []int {
	out := []int{r.First}
	var said []string
	if r.failure >= 0 {
		f := e.candidate(r.failure)
		said = []string{oneLine(f.message()), oneLine(f.wrapper)}
	}
	for i := r.First + 1; i <= min(r.Last, r.First+maxReportLines); i++ {
		l := e.lines[i]
		t := strings.TrimSpace(plain(l.text))
		if t == "" || l.cut || frameStart.MatchString(t) || strings.HasPrefix(t, "Suppressed:") {
			continue
		}
		_, exception := marker(t, &chain{})
		if throwableHead.MatchString(exception) || exception != t && typeHead.MatchString(exception) || restated(t, said) {
			out = append(out, i)
		}
	}
	return out
}

// restated reports that one of the messages said holds the line t, or starts
// on it.
func restated(t string, said []string) bool {
	t = oneLine(maskMessage(t))
	return len(t) >= 8 && slices.ContainsFunc(said, func(m string) bool {
		return len(m) >= 8 && (strings.Contains(m, t) || strings.Contains(t, m[:min(len(m), statementStart)]))
	})
}
