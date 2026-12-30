package main

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/diageval"
)

// Whether an excerpt that leaves the cluster still means what the log said.
// docs/AI-Investigation.md, "How the meaning of an excerpt is measured", has
// the criteria. Leaks and false positives are TestExcerptCoverage's subject.

// meaningFact is something an operator must learn from a failure, read from
// its log before the disclosure policy that is measured was written.
type meaningFact struct {
	Part  string   // "problem": what went wrong; "subject": what it concerns
	Say   []string // any of these states it; [HOST] stands for a host's alias
	Guard string   // why the policy may hide it: "business" in Strict; "clinical" or "credential" in both modes
}

func (f meaningFact) guarded(balanced bool) bool {
	return f.Guard != "" && (f.Guard != "business" || !balanced)
}

type meaning int

const (
	meaningExact     meaning = iota // the reviewed reason in the log's own words
	meaningKept                     // every fact is stated, with aliases for protected identifiers
	meaningProtected                // only facts are missing that the policy protects on purpose
	meaningWeakened                 // what went wrong is stated, something it concerns is not
	meaningLost                     // what went wrong is not stated
)

var meaningNames = []string{"exact", "kept with aliases", "protected", "weakened", "lost"}

// aliasKind is an alias or, in Balanced, its number.
var aliasKind = regexp.MustCompile(`\[([A-Z]+)(?:_[A-Z2-7]{16}|-\d+)\]`)

func judgeMeaning(in diageval.Incident, facts []meaningFact, sent string, balanced bool) meaning {
	if in.Reason.StatedIn(sent) {
		return meaningExact
	}
	sent = aliasKind.ReplaceAllString(strings.ReplaceAll(sent, `\"`, `"`), "[$1]")
	missing, open, problem := false, false, false
	for _, f := range facts {
		if (diageval.Fact{f.Say}).StatedIn(sent) {
			continue
		}
		missing = true
		if !f.guarded(balanced) {
			open, problem = true, problem || f.Part == "problem"
		}
	}
	switch {
	case !missing:
		return meaningKept
	case !open:
		return meaningProtected
	case problem:
		return meaningLost
	}
	return meaningWeakened
}

// meaningCount is the result of one mode.
type meaningCount struct {
	of  int
	ids [meaningLost + 1][]string
}

func (c meaningCount) preserved() int { return len(c.ids[meaningExact]) + len(c.ids[meaningKept]) }

// achievable leaves out what only a protected word would complete.
func (c meaningCount) achievable() int { return c.of - len(c.ids[meaningProtected]) }

func measureMeaning(t *testing.T, incidents []diageval.Incident, balanced bool) meaningCount {
	t.Helper()
	reviewed := map[string][]meaningFact{}
	data, err := os.ReadFile("testdata/diagnostic_meaning.json")
	if err == nil {
		err = json.Unmarshal(data, &reviewed)
	}
	if err != nil {
		t.Fatal(err)
	}
	var c meaningCount
	for _, in := range incidents {
		if len(in.TargetLog()) == 0 || len(in.Primary) == 0 || len(in.Reason) == 0 {
			continue
		}
		data, known := evalRead(t, in)
		var selected []string
		for _, b := range selectFailureBlocks(data, known).Blocks {
			selected = append(selected, b.Lines...)
		}
		if !in.Reason.StatedIn(strings.Join(selected, "\n")) {
			continue // a matter of selection, not of disclosure
		}
		c.of++
		sent := sentExcerpt(data, known, balanced)
		facts := reviewed[in.ID]
		got := judgeMeaning(in, facts, sent, balanced)
		if got != meaningExact && len(facts) == 0 {
			t.Errorf("%s no longer states its reason and has no reviewed facts:\n%s", in.ID, sent)
		}
		c.ids[got] = append(c.ids[got], in.ID)
	}
	return c
}

// sentExcerpt is what a provider receives of a log in one of the modes.
func sentExcerpt(data []byte, known logFailures, balanced bool) string {
	p := testPolicy()
	if balanced {
		p.masks = newIdentifierMasks()
	}
	text := p.failureContext(data, known).Text
	p.protectIdentifiers(text)
	if text = p.excerpt(text); balanced {
		text = p.masks.render(p.scope, text)
	}
	return text
}

func TestDiagnosticMeaning(t *testing.T) {
	var incidents []diageval.Incident
	for _, set := range []diageval.Set{diageval.Development, diageval.Regression, diageval.Recommendation} {
		incidents = append(incidents, loadIncidents(t, set)...)
	}
	for _, mode := range []struct {
		name     string
		balanced bool
		// The least that the last review found, and the incidents whose meaning
		// it accepted as weakened or lost. docs/AI-Investigation.md says why.
		exact, preserved int
		short            []string
	}{
		{"strict", false, 162, 172, []string{"d-c-flag-unknown", "d-r-class-not-found", "r-b-roster-overlap", "r-t-native-lib"}},
		{"balanced", true, 188, 197, []string{"d-c-flag-unknown", "d-m-retry-storm", "r-t-native-lib"}},
	} {
		c := measureMeaning(t, incidents, mode.balanced)
		if len(c.ids[meaningExact]) < mode.exact || c.preserved() < mode.preserved {
			t.Errorf("%s: less is preserved than reviewed", mode.name)
		}
		for _, id := range slices.Concat(c.ids[meaningWeakened], c.ids[meaningLost]) {
			if !slices.Contains(mode.short, id) {
				t.Errorf("%s: %s is newly weakened or lost", mode.name, id)
			}
		}
		t.Logf("%s: %d of %d preserved (%d%%), %d%% of what may be sent", mode.name, c.preserved(), c.of, percent(c.preserved(), c.of), percent(c.preserved(), c.achievable()))
		for m, ids := range c.ids {
			slices.Sort(ids)
			if meaning(m) == meaningExact {
				ids = nil
			}
			t.Logf("  %s: %d %v", meaningNames[m], len(c.ids[m]), ids)
		}
	}
}

// Messages that common software prints, chosen before the policy's words
// were. They show whether the policy knows how failures are described or only
// the corpus it was reviewed with. Each states what must still be told.
var publishedFailures = []struct{ line, told string }{
	{"ERROR org.apache.kafka.common.errors.TimeoutException: Topic events not present in metadata after 60000 ms.", "not present in metadata after 60000 ms"},
	{"ERROR org.apache.kafka.common.errors.RecordTooLargeException: The message is 1048889 bytes when serialized which is larger than 1048576", "larger than"},
	{"ERROR o.a.k.c.c.i.ConsumerCoordinator : Attempt to heartbeat failed since group is rebalancing", "heartbeat failed since group is rebalancing"},
	{"FATAL:  remaining connection slots are reserved for non-replication superuser connections", "remaining connection slots are reserved"},
	{"ERROR:  deadlock detected", "deadlock detected"},
	{"ERROR:  canceling statement due to statement timeout", "canceling statement due to statement timeout"},
	{"ERROR:  could not serialize access due to concurrent update", "could not serialize access due to concurrent update"},
	{"FATAL:  the database system is starting up", "database system is starting up"},
	{"ERROR 1213 (40001): Deadlock found when trying to get lock; try restarting transaction", "Deadlock found when trying to get lock"},
	{"ERROR 1040 (HY000): Too many connections", "Too many connections"},
	{"ERROR redis: OOM command not allowed when used memory > 'maxmemory'.", "command not allowed when used memory"},
	{"ERROR READONLY You can't write against a read only replica.", "write against a read only replica"},
	{"ERROR LOADING Redis is loading the dataset in memory", "is loading the dataset in memory"},
	{"ERROR MISCONF Redis is configured to save RDB snapshots, but it's currently unable to persist to disk.", "unable to persist to disk"},
	{"MongoServerSelectionError: connection timed out after 30000 ms, no primary available in the replica set", "no primary available in the replica set"},
	{"ERROR x509: certificate signed by unknown authority", "certificate signed by unknown authority"},
	{"ERROR tls: failed to verify certificate: x509: certificate has expired or is not yet valid", "certificate has expired or is not yet valid"},
	{"ERROR remote error: tls: handshake failure", "handshake failure"},
	{"Error: self signed certificate in certificate chain", "self signed certificate in certificate chain"},
	{"Error: unable to verify the first certificate", "unable to verify the first certificate"},
	{"ERROR invalid_grant: refresh token has been revoked", "refresh token has been revoked"},
	{"ERROR jwt: signature verification failed, algorithm mismatch", "signature verification failed"},
	{"ERROR request is unauthorized: missing scope claim in access token", "missing scope claim"},
	{"ERROR forbidden: user lacks the required role to impersonate service accounts", "lacks the required role"},
	{"ERROR HikariPool-1 - Connection is not available, request timed out after 30000ms.", "Connection is not available, request timed out after 30000ms"},
	{"ERROR failed to acquire lease: context canceled", "failed to acquire lease: context canceled"},
	{"ERROR semaphore acquisition timed out after 5s", "semaphore acquisition timed out"},
	{"ERROR pool exhausted: no idle connections, 20 waiters", "pool exhausted: no idle connections"},
	{"ERROR bind: address already in use", "address already in use"},
	{"ERROR open /data/index.db: too many open files", "too many open files"},
	{"ERROR write /data/wal: no space left on device", "no space left on device"},
	{"ERROR exec /app/server: exec format error", "exec format error"},
	{"ERROR invalid memory address or nil pointer dereference", "nil pointer dereference"},
	{"java.lang.OutOfMemoryError: GC overhead limit exceeded", "GC overhead limit exceeded"},
	{"java.lang.OutOfMemoryError: Metaspace", "Metaspace"},
	{"java.lang.UnsupportedClassVersionError: compiled by a more recent version of the Java Runtime", "compiled by a more recent version"},
	{"ERROR FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory", "heap out of memory"},
	{"ERROR upstream prematurely closed connection while reading response header from upstream", "upstream prematurely closed connection"},
	{"ERROR rpc error: code = Unavailable desc = transport is closing", "transport is closing"},
	{"ERROR circuit breaker is open: payment gateway calls are short-circuited", "circuit breaker is open"},
	{"ERROR failed to parse YAML: mapping values are not allowed in this context at line 12 column 9", "mapping values are not allowed in this context at line 12"},
	{"ERROR schema migration 42 is dirty, fix and force version", "migration 42 is dirty"},
	{"ERROR no matching manifest for linux/arm64 in the manifest list entries", "no matching manifest for linux/arm64"},
	{"ERROR leader election lost: failed to renew lease within deadline", "leader election lost"},
	{"ERROR etcdserver: mvcc: database space exceeded", "database space exceeded"},
	{"ERROR 429 Too Many Requests: quota exceeded, retry after 30s", "quota exceeded"},
	{"ModuleNotFoundError: No module named 'psycopg2'", "No module named 'psycopg2'"},
	{"ERROR GLIBC_2.34 not found (required by /app/server)", "not found (required by"},
	{"ERROR Consumer rejected: offset out of range for partition 3", "offset out of range for partition 3"},
	{"ERROR unsupported protocol scheme", "unsupported protocol scheme"},
}

func TestPublishedFailures(t *testing.T) {
	for _, mode := range []struct {
		name     string
		balanced bool
		told     int
	}{{"strict", false, 49}, {"balanced", true, 49}} {
		var lost []string
		for _, f := range publishedFailures {
			p := testPolicy()
			if mode.balanced {
				p.masks = newIdentifierMasks()
			}
			if got := sentLine(p, f.line); !strings.Contains(strings.ToLower(got), strings.ToLower(f.told)) {
				lost = append(lost, got)
			}
		}
		told := len(publishedFailures) - len(lost)
		t.Logf("%s: %d of %d still tell what failed; the others:\n%s", mode.name, told, len(publishedFailures), strings.Join(lost, "\n"))
		if told < mode.told {
			t.Errorf("%s: less than reviewed", mode.name)
		}
	}
}
