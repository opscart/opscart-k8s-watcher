package logsignal

import (
	"regexp"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// answeredClient is a record's own statement that it answered a request with a
// client error: "(returned 404)", ", returning 400 to client". The words
// follow a separator, since a subject before them would be another service:
// "inventory returned 404" reports a failed dependency.
var answeredClient = regexp.MustCompile(`(?i)(?:^|[(\[,;]\s*|\band )(?:return(?:ed|ing)|respond(?:ed|ing)(?: with)?|answer(?:ed|ing)(?: with)?|sent|sending)(?: an?)?(?: http)?(?: status)?(?: code)?:? 4\d\d\b`)

// answered reports a failure record that a running, ready application wrote
// about a request it rejected. The request was answered as designed, so the
// record is no failure of the application. It only ever lowers a report that
// was already read as one.
func (f failure) answered(ending Ending) bool {
	if ending != EndingHealthy || f.uncaught || f.phase == investigation.PhaseShutdown {
		return false
	}
	text := f.message()
	if f.wrapper != "" {
		text += " / " + f.wrapper
	}
	if host, _ := failingHost(text); host != "" {
		return false
	}
	// What the application tried and failed to do is a failure, whatever it
	// answered; so is an exception nothing caught.
	return answeredClient.MatchString(text) && !dependencyWord.MatchString(text) && !attempt.MatchString(notFoundText.ReplaceAllString(text, "not found")) && !notCaught.MatchString(text)
}

// notFoundText is a lookup without a result, not an attempt that failed.
var notFoundText = regexp.MustCompile(`(?i)\b(?:could not|cannot|can't) be found\b`)

var notCaught = regexp.MustCompile(`(?i)\b(?:unhandled|uncaught)\b`)
