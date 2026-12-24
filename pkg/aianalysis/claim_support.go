package aianalysis

import (
	"regexp"
	"slices"
	"strings"
)

// Support for what a finding states. A finding may use its own words, so two
// questions are asked of it: does it bring up a kind of problem the evidence
// says nothing about, and is most of what it says found nowhere in the
// evidence? Configuration values do not count for the first: that a container
// refers to a Secret is no evidence of a wrong credential.

// problemKinds are kinds of problem, each with the words by which evidence
// would report it.
var problemKinds = []struct{ claims, reports *regexp.Regexp }{
	kind(`certificates?|tls|ssl|x509`, `certificate|tls|ssl|x509|\bca\b|handshake`),
	kind(`dns|name resolution|resolve the (?:host|name)`, `dns|no such host|name resolution|lookup|enotfound|eai_again|getaddrinfo|resolve`),
	kind(`firewalls?|network polic(?:y|ies)|security groups?`, `firewall|network ?polic|security group`),
	kind(`network|connectivity|unreachable|cannot reach|connection`, `network|connect|unreachable|reach|timed? ?out|timeout|refused|\bdial|socket|etimedout|no route|host|request|broker|server|upstream`),
	kind(`disks?|storage|out of space|inodes?|filesystem|file system`, `disk|space|storage|enospc|volume|inode|file ?system|watermark|mount|bucket`),
	kind(`memory leak|leak(?:s|ing|ed)?`, `leak`),
	kind(`deadlock(?:s|ed)?|race condition`, `deadlock|race|lock`),
	kind(`quota|rate[- ]limit\w*|throttl\w+`, `quota|limit|throttl|too many|429|exceed|allowed|capacity`),
	kind(`permissions?|rbac|unauthori[sz]ed|forbidden|access (?:is |was )?denied`, `permission|denied|forbidden|authori[sz]|rbac|40[13]|access|not allowed|eacces`),
	kind(`credentials?|passwords?|expired|expiry`, `credential|password|secret|token|expir|login|authenti|key|40[13]|jwt|valid`),
	kind(`(?:recent |new |latest |last )(?:deployment|release|rollout|change|update|upgrade)|regression`, `deployment changed|rollout|released|upgraded|revision`),
	kind(`(?:configuration |config )?files? (?:is|are|was|were) (?:missing|absent|not)|missing (?:\w+ )?files?`, `no such file|not found|missing|enoent|does not exist|cannot open|could not open|file`),
	kind(`corrupt\w*`, `corrupt|checksum|malformed|invalid|unexpected eof|parse`),
	kind(`hardware|node (?:failure|crash|outage)|kernel`, `hardware|node|kernel`),
	kind(`attack\w*|malicious|compromis\w+|malware`, `attack|malicious|compromis|malware`),
	kind(`database|sql`, `database|\bdb\b|sql|postgres|mysql|mongo|jdbc|hikari|datasource|-db\b`),
	kind(`traffic|overload\w*|high load`, `traffic|load|requests|too many|capacity`),
	kind(`bug|defect`, `\bbug\b|defect`),
}

func kind(claims, reports string) struct{ claims, reports *regexp.Regexp } {
	return struct{ claims, reports *regexp.Regexp }{regexp.MustCompile(`(?i)\b(?:` + claims + `)\b`), regexp.MustCompile(`(?i)` + reports)}
}

// neutralWords carry no claim of their own in a finding.
var neutralWords = wordSet(`about accept accepted according after again against already also although another application because been
 before being cannot check container containing contains could crash crashes crashing current currently does during each earlier either ended
 encounter encountered encounters error errors every evidence exit exits exited exiting explicitly fail failed failing fails failure
 failures find from have having however indicate indicates indicating item itself keeps kubernetes last later latest least left level
 likely multiple need needs none only operation other output over process program raised reason repeatedly report reported reporting
 reports result resulting return returned returning returns running same shows show since some specific start started starting starts state
 stated supplied states status still stop stopped stops such than that their them then there these they this those through trying unable under
 service unknown until used uses using what when where whether which while whose will with within without would`)

var (
	claimEnd = regexp.MustCompile(`[.;!?]["')]?\s+`)
	// leavesOpen starts what a sentence only calls unknown, conditional or
	// asked: "the evidence does not show whether the certificate expired".
	// A "why" or "that" after it takes what follows for granted.
	leavesOpen = regexp.MustCompile(`(?i)\b(?:(?:do|does|did|is|are|was|were|can|could)(?: ?not|n['’]t) (?:be )?(?:show|say|identify|identified|establish|established|state|stated|reveal|explain|tell|indicate|include|contain|name|determine|determined|known|shown|clear)|unknown|unclear|whether|if)\b(?: (?:why|that)\b)?`)
)

// claimed is what text states as a fact, without what it leaves open.
func claimed(text string) string {
	var out []string
	for _, s := range claimEnd.Split(text, -1) {
		if loc := leavesOpen.FindStringIndex(s); loc != nil && !strings.HasSuffix(s[:loc[1]], " why") && !strings.HasSuffix(s[:loc[1]], " that") {
			s = s[:loc[0]]
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// unsupportedClaim reports a finding that raises a kind of problem no
// evidence reports, or that is mostly about things no evidence mentions.
func (k knownText) unsupportedClaim(text string) bool {
	text = claimed(text)
	var reported strings.Builder
	for _, item := range k.req.Evidence {
		if item.Type != EvidenceConfiguration {
			reported.WriteString(item.Summary + " " + item.Details + "\n")
		}
	}
	for _, p := range problemKinds {
		if claims := p.claims.FindString(text); claims != "" && !p.reports.MatchString(reported.String()) {
			return true
		}
	}
	words, unknown := 0, 0
	for _, w := range claimWords(text) {
		words++
		if !strings.Contains(k.text, stem(w)) {
			unknown++
		}
	}
	return unknown >= 3 && 2*unknown > words
}

var claimWord = regexp.MustCompile(`[a-z][a-z0-9_-]{3,}`)

func claimWords(text string) []string {
	return slices.DeleteFunc(claimWord.FindAllString(strings.ToLower(text), -1), func(w string) bool { return neutralWords[w] })
}

// stem is the start of a word, by which its forms are taken for one.
func stem(w string) string { return w[:min(len(w), 5)] }

var statedNumber = regexp.MustCompile(`\b\d{2,}\b`)

// supporting returns the citations of text. When no cited item shares a
// word, name or number with it, they are no support: the item that shares
// the most is cited instead, if there is one.
func (k knownText) supporting(text string, sources []int) []int {
	words := append(claimWords(text), namesIn(text)...)
	words = append(words, statedNumber.FindAllString(text, -1)...)
	shared := func(n int) int {
		if n < 1 || n > len(k.req.Evidence) {
			return 0
		}
		item, count := k.req.Evidence[n-1], 0
		body := strings.ToLower(item.Summary + " " + item.Details)
		for _, w := range words {
			if strings.Contains(body, stem(w)) {
				count++
			}
		}
		return count
	}
	if slices.ContainsFunc(sources, func(n int) bool { return shared(n) > 0 }) {
		return sources
	}
	best, most := 0, 0
	for n := range k.req.Evidence {
		if c := shared(n + 1); c > most {
			best, most = n+1, c
		}
	}
	if best == 0 {
		return sources
	}
	return []int{best}
}
