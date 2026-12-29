package logsignal

import (
	"hash/maphash"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Aggregation of failure reports. Two levels are kept while a read is
// examined:
//
//   - a pattern is what a reader calls one failure: the same exception,
//     operation, peer, port, condition and code. It holds the merged report
//     that is presented;
//   - a group is a pattern about one named instance (partition 7), with its
//     own first and last report, count and workers.
//
// Both are bounded by maxFailureGroups, whatever the read holds. What is
// presented is chosen from them afterwards (failure_projection.go), so a
// presentation limit never decides what evidence is kept.

const (
	maxFailureGroups = 512
	recentGroups     = 64   // the newest are kept, whatever they say
	maxWorkers       = 8    // workers counted apart in one group
	protectedClass   = 8    // groups of one kind of failure that others do not displace
	maxDistinct      = 8192 // distinct failures counted exactly
)

// failureKind is what was attempted and how it failed.
type failureKind struct {
	verb string
	cond investigation.Condition
}

func (f failure) sorted() failureKind {
	cond, _ := f.condition()
	verb, _, _ := strings.Cut(f.operation, "_")
	return failureKind{verb, cond}
}

// failureClass counts the groups of one kind.
type failureClass struct {
	kind failureKind
	size int
}

type failurePattern struct {
	failure
	key    uint64
	class  *failureClass
	order  int // of its first report
	groups int
	// incomplete: a group of it was dropped, so what became of each instance
	// is not known.
	incomplete bool
}

type workerCount struct {
	worker uint64
	count  int
	last   int
}

// failureGroup counts reports. Lines are indexes in the read.
type failureGroup struct {
	key         uint64
	pattern     *failurePattern
	id          identity
	first, last int
	count       int
	workers     []workerCount
	others      int // reports of workers beyond maxWorkers
	unnamed     int // reports that name no worker
	contested   bool
	// served: another worker's success about the same thing was read since the
	// first report. amid: a worker of the group failed again after one, so
	// what works for the others does not show that it works for it.
	served, amid bool
	rank         int
	// text and at are its first report and until is the time of its last. They
	// stand for the failure when the other instances of it have recovered.
	text      string
	at, until time.Time
}

// failureGroups aggregates the reports of one read, in line order.
type failureGroups struct {
	names     *Identities
	successes *successes
	patterns  map[uint64]*failurePattern
	groups    map[uint64]*failureGroup
	list      []*failureGroup // by creation
	classes   map[failureKind]*failureClass
	seen      map[uint64]bool // distinct patterns; true once one was dropped
	next      int
	reports   int
	dropped   int  // reports of groups that are no longer kept
	uncounted bool // more distinct failures than seen can hold
	previous  statedReport
}

// statedReport is the latest report that states a specific error code: whose
// it is, its code with the sentence that follows, and its peer.
type statedReport struct {
	pattern    *failurePattern
	worker     uint64
	statement  string
	dependency uint64
	port       uint16
}

// restates finds the pattern of the report just before f when f is the same
// failure logged once more, as a client library and its caller do: the same
// named worker states the same code and sentence, and the two do not name
// different peers. A code alone never joins two reports, and the two stay
// separate groups because only one may know the peer.
func (g *failureGroups) restates(now statedReport) *failurePattern {
	was := g.previous
	if was.pattern == nil || was.pattern.groups == 0 || now.statement == "" || now.statement != was.statement ||
		now.worker == uint64(Unknown) || now.worker != was.worker ||
		now.dependency != was.dependency && now.dependency != uint64(Unknown) && was.dependency != uint64(Unknown) ||
		now.port != was.port && now.port != 0 && was.port != 0 {
		return nil
	}
	return was.pattern
}

// codeStatement is a specific error code and the rest of its sentence.
func codeStatement(f failure) string {
	if !specificCode(f.code) {
		return ""
	}
	at := strings.Index(f.selected, f.code)
	if at < 0 {
		return ""
	}
	text, _, _ := strings.Cut(f.selected[at:], ". ")
	if text = strings.TrimRight(text, ". "); len(text) == len(f.code) {
		return ""
	}
	return text
}

func newFailureGroups(names *Identities, s *successes) *failureGroups {
	return &failureGroups{names: names, successes: s, patterns: map[uint64]*failurePattern{}, groups: map[uint64]*failureGroup{},
		classes: map[failureKind]*failureClass{}, seen: map[uint64]bool{}}
}

// add counts the report f, whose first line is header, and returns the key
// of its pattern.
func (g *failureGroups) add(f failure, header string) uint64 {
	g.reports++
	f.judge()
	parts, host := f.identifying()
	id := g.names.failureIdentity(f, host)
	pk := maphash.Comparable(g.names.seed, struct {
		parts      string
		dependency uint64
		port       uint16
	}{parts, id.dependency, id.port})
	worker := g.names.workerOf(header)
	now := statedReport{worker: worker, statement: codeStatement(f), dependency: id.dependency, port: id.port}
	p := g.patterns[pk]
	if p == nil {
		p = g.restates(now)
	}
	if p != nil {
		p.merge(f)
	} else {
		kind := f.sorted()
		class := g.classes[kind]
		if class == nil {
			class = &failureClass{kind: kind}
			g.classes[kind] = class
		}
		p = &failurePattern{failure: f, key: pk, class: class, order: g.next}
		p.pattern, p.recounted = pk, g.seen[pk]
		g.patterns[pk] = p
		p.incomplete = p.recounted
		if _, known := g.seen[pk]; !known {
			p.incomplete = g.uncounted // it may have been dropped before
			if len(g.seen) < maxDistinct {
				g.seen[pk] = false
			} else {
				g.uncounted = true
			}
		}
	}
	now.pattern = p
	g.previous = now
	g.next++
	gk := maphash.Comparable(g.names.seed, [2]uint64{pk, id.scope})
	group := g.groups[gk]
	if group == nil {
		group = &failureGroup{key: gk, pattern: p, id: id, first: f.first, contested: g.successes.concern(id), text: f.selected, at: f.at}
		p.groups++
		p.contested = p.contested || group.contested
		p.class.size++
		g.groups[gk] = group
		g.list = append(g.list, group)
	}
	group.count++
	group.last, group.until = f.end-1, later(group.until, f.last)
	group.work(worker, group.last)
	group.rank = group.evidence()
	if len(g.list) > maxFailureGroups {
		g.evict()
	}
	return p.key
}

func (g *failureGroup) work(worker uint64, line int) {
	if worker == uint64(Unknown) {
		g.unnamed++
		return
	}
	for i := range g.workers {
		if w := &g.workers[i]; w.worker == worker {
			w.count, w.last = w.count+1, line
			g.amid = g.amid || g.served
			return
		}
	}
	if len(g.workers) == maxWorkers {
		g.others++
		return
	}
	g.workers = append(g.workers, workerCount{worker, 1, line})
}

const smallClass = 1 << 3 // the weight, in evidence, of belonging to a rare kind of failure

// evidence orders groups by what keeping one is worth: a failure that stood
// and was reported as one, one that ended something, one of a rare kind
// (added in evict), one that a success also speaks about, and one that
// repeatedly states a condition. It decides only what is kept, never which
// failure explains the run.
func (g *failureGroup) evidence() int {
	p := g.pattern
	return p.weight()<<4 | flag(g.contested)<<2 | flag(p.class.kind.cond != investigation.ConditionNone && g.count >= repeatedShape)<<1 |
		flag(p.class.kind.cond != investigation.ConditionNone)
}

// weight ranks whether a failure stood, was reported as one and ended
// something.
func (f *failure) weight() int {
	stood := f.disposition == investigation.DispositionNone && f.phase != investigation.PhaseShutdown
	return flag(stood)<<2 | flag(!f.warning || f.count >= repeatedShape)<<1 | flag(f.uncaught || f.terminal)
}

func flag(b bool) int {
	if b {
		return 1
	}
	return 0
}

// evict drops the group worth least, except the newest: of equals the one
// whose kind of failure has the most groups, and then the later.
func (g *failureGroups) evict() {
	worst, rank, crowd := 0, 0, 0
	for i, c := range g.list[:len(g.list)-recentGroups] {
		n := c.pattern.class.size
		r := c.rank
		if n <= protectedClass {
			r += smallClass
		}
		if i == 0 || r < rank || r == rank && n >= crowd {
			worst, rank, crowd = i, r, n
		}
	}
	c := g.list[worst]
	g.list = slices.Delete(g.list, worst, worst+1)
	delete(g.groups, c.key)
	g.dropped += c.count
	c.pattern.incomplete = true
	if c.pattern.class.size--; c.pattern.class.size == 0 {
		delete(g.classes, c.pattern.class.kind)
	}
	if c.pattern.groups--; c.pattern.groups == 0 {
		delete(g.patterns, c.pattern.key)
		if _, counted := g.seen[c.pattern.key]; counted {
			g.seen[c.pattern.key] = true
		}
	}
}

// succeeded notes a success that worker reports, which may recover or
// contradict a failure: the groups it may concern are not dropped before
// others.
func (g *failureGroups) succeeded(id identity, worker uint64, line int) {
	related := false
	for _, c := range g.list {
		if !id.concerns(c.id) {
			continue
		}
		related = true
		if !c.contested {
			c.contested, c.pattern.contested = true, true
			c.rank = c.evidence()
		}
		c.served = c.served || id == c.id && worker != uint64(Unknown) && !slices.ContainsFunc(c.workers, func(w workerCount) bool { return w.worker == worker })
	}
	g.successes.add(id, worker, line, related)
}

// failures are the kept patterns in the order they were first reported.
func (g *failureGroups) failures() []failure {
	kept := slices.SortedFunc(maps.Values(g.patterns), func(a, b *failurePattern) int { return a.order - b.order })
	out := make([]failure, len(kept))
	for i, p := range kept {
		out[i] = p.failure
	}
	return out
}

// identifying are the parts that make reports the same failure, without the
// peer's port, and the host its message names. Location and wording are not
// part of them: one report may print frames that another omits. An error
// code is one part among them and never joins reports by itself, and neither
// does an operation that no list of verbs knows: its words tell it apart.
func (f failure) identifying() (string, string) {
	cond, subject := f.condition()
	host, entity := failingHost(f.selected)
	k := []string{string(f.kind), f.exception, string(cond), subject, host, entity, f.code, f.attempted()}
	if f.vague {
		// Only its words tell one such record from another. Values in them
		// (times, counts, ids) hold digits and are not among its words.
		words := slices.Sorted(maps.Keys(contentWords(f.selected)))
		k = append(k, words[:min(len(words), 12)]...)
	}
	return strings.Join(k, "\x00"), host
}

func (f *failure) merge(g failure) {
	f.count++
	if !explains(f.message(), f.exception) && explains(g.message(), g.exception) {
		f.stated, f.wrapper = g.message(), g.wrapper
	}
	if len(f.context) < 8 {
		f.context = append(f.context, g.selected)
	}
	f.vague = f.vague && g.vague
	if f.variable != g.variable {
		f.variable, f.lookup = "", "" // reports of one kind about different names
	}
	f.end, f.last = g.end, later(f.last, g.last)
	f.uncaught = f.uncaught || g.uncaught
	f.terminal = f.terminal || g.terminal
	f.blocked = f.blocked || g.blocked
	if f.disposition != g.disposition {
		f.disposition = investigation.DispositionNone // reported both ways: not settled by the log
	}
	f.warning = f.warning && g.warning
	f.partial = f.partial || g.partial
	if g.chain > f.chain {
		f.chain, f.outer = g.chain, g.outer
	}
	if f.file == "" {
		f.file, f.line = g.file, g.line
	}
	if f.operation == "" {
		f.operation = g.operation // only a restatement differs in it
	}
	if g.phase == investigation.PhaseStartup {
		f.phase = investigation.PhaseStartup
	}
	if f.format == investigation.FormatUnknown {
		f.format = g.format
	}
}

// later is the later of two times, either of which may be unknown.
func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
