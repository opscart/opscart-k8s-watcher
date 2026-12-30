package logsignal

import (
	"strings"
	"unicode"
)

// The closed vocabulary release keeps in text that nothing else shows to be
// safe: function words and the general words by which programs describe
// their work and its failure. It names no product, person or business
// object. A word is added only when it is that general: every word here is
// one that a passphrase could show.

var plainWords = func() map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq(plainWordList) {
		out[w] = true
	}
	return out
}()

// plainWord reports a word of the vocabulary, inflected or not.
func plainWord(word string) bool {
	w := strings.ToLower(strings.ReplaceAll(word, "’", "'"))
	if Inflected(w, plainWords) {
		return true
	}
	if parts := strings.FieldsFunc(w, func(r rune) bool { return r == '-' || r == '/' }); len(parts) > 1 {
		for _, p := range parts {
			if number := strings.Trim(p, digits) == ""; !number && !plainWord(p) || number && len(p) > 3 {
				return false
			}
		}
		return true
	}
	return false
}

// Inflected reports a lower-case word of a vocabulary, or an English
// inflection of one.
func Inflected(w string, words map[string]bool) bool {
	if words[w] {
		return true
	}
	if len(w) < 4 || !unicode.IsLetter(rune(w[0])) {
		return false
	}
	for _, end := range []string{"'s", "s", "es", "ed", "d", "ing", "ly", "r", "er", "able"} {
		stem, ok := strings.CutSuffix(w, end)
		if !ok || len(stem) < 3 {
			continue
		}
		if words[stem] || words[stem+"e"] || strings.HasSuffix(stem, "i") && words[stem[:len(stem)-1]+"y"] ||
			stem[len(stem)-1] == stem[len(stem)-2] && words[stem[:len(stem)-1]] {
			return true
		}
	}
	return false
}

const plainWordList = `
	a about above absent accept accepted access accident account across act action active actual add address admin aes after again against ago agree ahead
	aim alert all allocate allow allowed almost alone along already also alternate although always am ambiguous among amount an and another answer any
	anyone anything anyway api app appear application apply approval approve april archive are args argument around array arrive as ask assertion assign
	assignment at attach attempt attribute aud audience audit august authenticate authentication authority authorization authorize automatic available
	average avoid await away back backend background backoff backup backwards bad balance base base64 basic batch be bean bearer because become been
	before began begin begun behavior behaviour behind being believable below between beyond bigger binary bind bit block body bool boolean boot both
	bound boundary bounds box branch break bridge broke broken broker browser bucket budget buffer bug build builder built bulk bundle but by byte bytes
	ca cache cached calculate calendar call callable caller can cancel cannot capacity carry case cast catalog catalogue cause cbc ceiling certificate
	chain change channel chaos character check checker checkpoint checksum child choose chose chosen chunk circular claim class clean clear client clock
	close closed cluster code collection collector column come command commit common compactor compare compatible compile compiled complete component
	compute concatenate concatenated condition config configuration configure confirm conflict connect connection consider consistency consistent constant
	constraint constructor consume consumed consumer contact contain container content context continue control convert coordinator copy core correct
	corrupt could couldn't count counter cover cpu crash create creating credit criteria critical csv current currently customer cut cycle daemon data
	database dataset date day db dead deadline deadlock debit debug december decide decimal declare decoder default define definitive degraded delay
	delegate deliberate deliver delivery demand denied deny dependency deploy deployment depth dereference derive describe description descriptor
	deserialize destination destroy detail detect device dial dict did didn't differ difference different digest digit direct directory disable disabled
	disagree disk dispatch dispatcher divide division dns do document does doesn't domain don't done double down download drain draining drill driver drop
	due dump duplicate during eacces each eaddrinuse earlier early econnaborted econnrefused econnreset edge edit eexist effect ehostunreach eio either
	element else elsewhere emfile empty enable enabled encode encoder encoding encounter end endpoint enetunreach enforce engine enoent enomem enospc
	enotfound enough ensure enter entire entity entries entry enum environment eperm epipe epoch equal erofs error escape establish etimedout evaluate
	even event every everything exact exceed exceeded except exception exchange exclude exclusive exec executable execute execution executor exercise
	exhaust exhausted exist existing exit exp expand expect expected expire expired explain explicit export exporter expose express expression extend
	extension external extra extract factory fail failed failing failover failure fall fallback false far fast fatal fault feature february feed fell
	fence fetch few field file filesystem fill filter final find fine finish first fit fix flag flight float flow flush folder follow font for force
	foreign forget fork form format forward found fraction frame framework free fresh freshness friday from full fully function further future gap gateway
	gave gc gcm general generate generation get gid give given global go goes going gone good goroutine got gpu grace grant granted graph greater grew
	group grow grpc guard guess had half halt hand handle handler handshake hang happen hard has hash hashable have having he head header health healthy
	heap heartbeat height held help here hidden high higher hit hmac hold home hook host hour house how html http https hung i iat id idempotent
	identifier identity idle idp ids if ignore ill image immediate implement import importer in inaccessible inactive incident include incoming
	incompatible incomplete inconsistent incorrect increase index indexer indicate individual inequivalent info information init initial initialise
	initialization initialize initializer inject injected inner input insert inside install instance instantiate instead instruction insufficient int
	integer integrity intended interface intermediate internal interrupt interrupted interval into invalid inventory invocation invoke io ip ipv4 ipv6 is
	isn't isolation iss issue issued issuer it item iterable iteration iterator its itself january java job join journal json jti july june just jvm jwt
	keep kept kernel key keyword kid kill killed kind knew know known label lack language large larger last late later latest launch layer ldap lead
	leader leak lease least leave ledger left legacy length less level library licence license lifetime like limit line lines link list listen listener
	listening literal live load loaded loader loading local location lock locked log logger logic login long longer look lookup loop lose lost low lower
	machine made main maintenance make malformed malloc manager mandatory manifest manual many map mapping march mark marker marshal master match maximum
	may me mean measure media member memory merge message met metadata method metric middle migrate migration millisecond minimum minute mismatch miss
	missing mixed mode model modify module moment monday monitor more most mount move much multiple must mutex my name named namespace nan native nbf near
	need negative negotiate nested network never new newer next nil no nobody node non none nor normal not note nothing notice notification notify
	november now null number oauth object observe obtain occupied occur october of off offer office offline offset often oidc ok okay old older omit
	omitted on once one online only open operand operation operator option optional or order ordinary origin original os other otherwise our out outbound
	outcome output outside over overflow overlap override own owner pack package page paid pair panic parallel parameter parent parse part partial
	partition partner party pass passed past patch path pattern pause payload pdf peer pending per percent perform period permanent permanently permission
	permit permitted persist phase phrase pid pipe pipeline place placeholder plain plan planner platform please plugin point policy poll poller pool pop
	port position positional positive possible post precondition prefix prepare presence present prevent previous primary print prior priority private
	problem proceed process processing produce produced producer product production profile program progress project promise property protect protocol
	provide provided provider provision provisioned proxy public publish pull purge push put quality quantity query queue quiet quorum quota raise ram ran
	random range rate rather raw reach reachable read readable reader readiness reading ready real reason rebuild receipt receive received recent
	recipient recognise recognize recommend reconnect record recover recovery recreate recursion redirect reduce refer reference refresh refuse refused
	region register registration registry rehearsal reject rejected relation release reload remain remaining remote remove rename render renew repair
	repeat replace replay replica replicate reply report reported reportedly repository represent request require required requires reserve reserved reset
	resolution resolve resolver resource respond response rest restart restore restrict result resume retain retention retired retry return reverse review
	revision revoke right ring role roll rollback root rotate round route router routine row rows rsa rule run runner runtime safe said same sample
	satisfy saturday save say says scale scan schedule scheduler schema scope screen script seal sealed search second section secure security see seed
	seek seem seen segment select selection self semaphore send sender sensor sent separate september sequence serial serialize serve server service
	serving session set setting settle setup several sha shape shard share shared sheet shell short should show shown shut shutdown side sign signature
	signed signer signing silent similar simple simulate simulated simulation since single site size skew skip slice slot slow small smaller snapshot so
	socket software sold some something sort source space span spec specific specified specify spend spent split sql ssl stack staff stage stale stall
	standard standby start started startup state statement static station statistics stats status stay step still stock stood stop stopped storage store
	str stream strict strictly string struct structure stuck subject submit subnet subscribe subscriptable subscription succeed success such suite sum
	sunday supply support supported suspend suspended swap switch symbol sync synchronize syntax system table tag take taken tally target task tcp team
	template temporarily temporary tenant term terminate test text than that the their them then there these they thing third this those thread threshold
	throttle through throughput throw thrown thursday tick ticket tid time timed timeout timestamp timezone tls to together told too took tool top topic
	total totals touch trace traceback track tracker traffic trailing transaction transfer transform transient transition transport tree tried trigger
	trip true truncate truncated trust trusted try tuesday tuple turn twice two type udp uid uint unable unavailable unbound uncaught undefined under
	underflow understand understood undo unexpected unhandled unhashable unique unit unknown unless unlock unmarshal unpack unreachable unrecognised
	unsatisfied unsupported until unused up update upgrade upload upper upstream uri url usable usage use used user using usual utc utf utility valid
	validate validation validator value variable variant vault vendor verification verify version very via view violate violation virtual vm volume wait
	waiting want warm warn warning was watch watcher way we wednesday weight well went were what when where whether which while who whole why wide width
	will window with withdraw without won won't word work worker workload workspace would wrap write writer writing written wrong wrote x509 xml yaml year
	yes yet you your zero zone
`
