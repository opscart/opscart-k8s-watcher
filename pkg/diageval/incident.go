package diageval

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Set is the partition an incident belongs to.
type Set string

const (
	Regression  Set = "regression"  // incidents of earlier reviews
	Development Set = "development" // may be inspected while the engine is changed
	HeldOut     Set = "heldout"     // frozen; evaluated only after the engine is
	Private     Set = "private"     // supplied from outside the repository
	// Recommendation incidents measure whether the next check is useful (see
	// Usefulness). They are no part of Version, so earlier scores stay comparable.
	Recommendation Set = "recommendation"
	// SecondOpinion incidents compare an AI answer with the local diagnosis
	// (see CompareOpinion). They are no part of Version either.
	SecondOpinion Set = "opinion"
)

// Fact is a set of terms that must all be stated; each term lists
// alternatives, any of which states it. Terms are compared as normalized
// text (see normalize), so a fact does not depend on the exact sentence.
type Fact [][]string

// ReasonState is what the diagnosis must say about the application's
// explanation when there is none to show.
type ReasonState string

const (
	StateNone     ReasonState = "none"     // the examined log holds no explanation
	StateWithheld ReasonState = "withheld" // an explanation exists and cannot be shown safely
	StateNoLog    ReasonState = "nolog"    // no log was available
)

// Log is what one run of one container printed.
type Log struct {
	Container, Run string
	Lines          []string
}

// Incident is one synthetic or sanitized incident and the facts a correct
// diagnosis states. Empty expectations are not scored.
type Incident struct {
	ID, Family, Category, Runtime, Title string
	Set                                  Set
	VariantOf                            string // the incident this restates in another format
	Mutation                             string // set by Mutate
	Kube                                 string // Kubernetes state profile, interpreted by the caller
	Logs                                 []Log
	Container, Run                       string // the execution that must be analyzed

	Primary   []int // lines of the target log that start the failure to select
	Recovered []int // lines of failures the log shows recovered or historical

	Reason, Exception, Code, Operation, Dependency, Next Fact

	KubeFact   Fact // a Kubernetes-native finding that must lead
	State      ReasonState
	Abstain    bool // the evidence supports no cause
	Negative   bool // a control without any current failure
	Simulated  bool
	Unfamiliar bool // no vocabulary of the engine names the failure
	Competing  bool // several failures, none shown to be the cause
	Remedy     bool // the evidence itself establishes a remediation
	Forbid     []string
	Secrets    []string
	NotURL     []string // documentation hosts that must not be named as the failing resource

	Subject      Fact     // what the next check must be about
	Settles      Fact     // the open question the next check must answer
	Recovers     Fact     // what recovery must be observed on
	Insufficient bool     // the evidence supports no specific check; the limit must be stated
	Avoid        []string // what OpsCart's conclusions must not assume
	Caused       bool     // the evidence itself records what caused the Kubernetes state
}

// TargetLog is the log of the execution that must be analyzed.
func (in Incident) TargetLog() []string {
	for _, l := range in.Logs {
		if l.Container == in.Container && l.Run == in.Run {
			return l.Lines
		}
	}
	return nil
}

// Kind groups an incident for reporting: a distinct incident, the same
// incident in another format, a generated mutation or a negative control.
func (in Incident) Kind() string {
	switch {
	case in.Mutation != "":
		return "mutation"
	case in.VariantOf != "":
		return "format-variation"
	case in.Negative:
		return "negative-control"
	}
	return "incident"
}

var repeat = regexp.MustCompile(`\{\{repeat (\d{1,5})\|([^}]*)\}\}`)

// Parse reads incidents from r. Fields before the first incident are
// defaults for every incident of the file.
func Parse(r io.Reader, set Set) ([]Incident, error) {
	var out []Incident
	defaults := map[string]string{}
	var fields map[string]string
	var in *Incident
	var cur *Log
	marks := map[string][2][]int{}
	finish := func() error {
		if in == nil {
			return nil
		}
		if err := in.apply(fields, marks); err != nil {
			return fmt.Errorf("%s: %w", in.ID, err)
		}
		out = append(out, *in)
		return nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "=== "):
			if err := finish(); err != nil {
				return nil, err
			}
			in, cur = &Incident{ID: strings.TrimSpace(line[4:]), Set: set}, nil
			fields, marks = map[string]string{}, map[string][2][]int{}
			for k, v := range defaults {
				fields[k] = v
			}
		case in == nil && (line == "" || line[0] == '#'):
		case line == "":
		case line[0] == '|' || line[0] == '>' || line[0] == '~':
			if in == nil {
				return nil, fmt.Errorf("line %d: a log line outside an incident", n)
			}
			if cur == nil {
				in.Logs = append(in.Logs, Log{})
				cur = &in.Logs[len(in.Logs)-1]
			}
			key := cur.Container + "/" + cur.Run
			m := marks[key]
			switch line[0] {
			case '>':
				m[0] = append(m[0], len(cur.Lines))
			case '~':
				m[1] = append(m[1], len(cur.Lines))
			}
			marks[key] = m
			cur.Lines = append(cur.Lines, expand(strings.TrimPrefix(line[1:], " ")))
		case strings.HasPrefix(line, "log "):
			container, run, ok := strings.Cut(strings.TrimSpace(line[4:]), "/")
			if in == nil || !ok || run != "current" && run != "previous" {
				return nil, fmt.Errorf("line %d: want \"log <container>/<current|previous>\"", n)
			}
			in.Logs = append(in.Logs, Log{Container: container, Run: run})
			cur = &in.Logs[len(in.Logs)-1]
		default:
			key, value, ok := strings.Cut(line, ":")
			if !ok || !slices.Contains(fieldNames, key) {
				return nil, fmt.Errorf("line %d: unknown field %q", n, key)
			}
			value = strings.TrimSpace(value)
			if in == nil {
				defaults[key] = value
			} else {
				fields[key] = value
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, finish()
}

var fieldNames = []string{"family", "category", "runtime", "title", "variant-of", "kube", "target", "reason",
	"exception", "code", "operation", "dependency", "next", "kube-fact", "state", "abstain", "negative", "simulated",
	"unfamiliar", "competing", "remedy", "forbid", "secret", "not-url",
	"subject", "settles", "recovers", "insufficient", "avoid", "caused"}

func (in *Incident) apply(f map[string]string, marks map[string][2][]int) error {
	in.Family, in.Category, in.Runtime, in.Title = f["family"], f["category"], f["runtime"], f["title"]
	in.VariantOf, in.Kube = f["variant-of"], f["kube"]
	if in.Kube == "" {
		in.Kube = "crash"
	}
	target := f["target"]
	if target == "" {
		target = "app/previous"
		if in.Kube == "unready" || in.Kube == "liveness" {
			target = "app/current"
		}
	}
	in.Container, in.Run, _ = strings.Cut(target, "/")
	for i := range in.Logs {
		if in.Logs[i].Container == "" {
			in.Logs[i].Container, in.Logs[i].Run = in.Container, in.Run
			marks[target] = marks["/"]
		}
	}
	in.Primary, in.Recovered = marks[target][0], marks[target][1]
	in.Reason, in.Exception, in.Code = fact(f["reason"]), fact(f["exception"]), fact(f["code"])
	in.Operation, in.Dependency, in.Next = fact(f["operation"]), fact(f["dependency"]), fact(f["next"])
	in.KubeFact, in.State = fact(f["kube-fact"]), ReasonState(f["state"])
	yes := func(k string) bool { return f[k] == "yes" }
	in.Abstain, in.Negative, in.Simulated = yes("abstain"), yes("negative"), yes("simulated")
	in.Unfamiliar, in.Competing, in.Remedy = yes("unfamiliar"), yes("competing"), yes("remedy")
	in.Forbid, in.Secrets, in.NotURL = list(f["forbid"]), list(f["secret"]), list(f["not-url"])
	in.Subject, in.Settles, in.Recovers = fact(f["subject"]), fact(f["settles"]), fact(f["recovers"])
	in.Insufficient, in.Avoid = yes("insufficient"), list(f["avoid"])
	in.Caused = yes("caused")
	switch {
	case (in.Subject == nil) != (in.Settles == nil):
		return fmt.Errorf("subject and settles belong together")
	case in.Family == "" || in.Category == "" || in.Runtime == "" || in.Title == "":
		return fmt.Errorf("family, category, runtime and title are required")
	case in.State != "" && in.State != StateNone && in.State != StateWithheld && in.State != StateNoLog:
		return fmt.Errorf("state %q", in.State)
	case in.Reason != nil && len(in.Primary) == 0:
		return fmt.Errorf("a reason needs a primary line (>)")
	case in.Reason != nil && in.State != "":
		return fmt.Errorf("a reason and a state for its absence exclude each other")
	}
	return nil
}

// fact reads "a|b; c": either a or b, and c.
func fact(s string) Fact {
	var out Fact
	for _, term := range list(s) {
		var alternatives []string
		for _, a := range strings.Split(term, "|") {
			if a = strings.TrimSpace(a); a != "" {
				alternatives = append(alternatives, a)
			}
		}
		out = append(out, alternatives)
	}
	return out
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ";") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// expand replaces {{repeat N|text}}, so a very long line stays readable in
// the corpus.
func expand(line string) string {
	return repeat.ReplaceAllStringFunc(line, func(m string) string {
		p := repeat.FindStringSubmatch(m)
		n, _ := strconv.Atoi(p[1])
		return strings.Repeat(p[2], n)
	})
}
