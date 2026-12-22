package logsignal

import (
	"regexp"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Credential expiry recognition. Expiry is only ever what a record states:
// an HTTP 401 alone never implies it, and a record that marks a fault drill
// states a simulated expiry, not a real one.

// SecretExpiredDetail is the single fixed form in which a recognized identity
// provider expiry error leaves this process (see Request.String). Readers of
// that form match it, never the original wording.
const SecretExpiredDetail = "detail=invalid_client: client secret expired"

// SimulatedExpiryDetail is the form of an expiry a fault drill simulated. It
// is never written as SecretExpiredDetail: a reader could not tell it from a
// real one.
const SimulatedExpiryDetail = "detail=invalid_client: simulated client secret expired"

// secretExpired matches the identity provider error for an expired client
// secret in a request record's detail field, optionally marked simulated.
var secretExpired = regexp.MustCompile(`^invalid_client:\s+(simulated\s+)?client secret (?:has )?expired[.!]?\s*$`)

// SecretExpiry reads a request record's detail value. A simulated error is
// ExpirySimulated; anything else that is not exactly this error is
// ExpiryNone.
func SecretExpiry(detail string) investigation.Expiry {
	m := secretExpired.FindStringSubmatch(detail)
	switch {
	case m == nil:
		return investigation.ExpiryNone
	case m[1] != "":
		return investigation.ExpirySimulated
	}
	return investigation.ExpiryReported
}

var (
	expiredRE    = regexp.MustCompile(`(?i)\b(?:secrets?|credentials?|tokens?|certificates?|passwords?)\s+(?:(?:is|has|have|are)\s+)?expired\b`)
	notExpiredRE = regexp.MustCompile(`(?i)\b(?:not|never)\s+(?:yet\s+)?expired\b|\bunexpired\b`)
	uncertainRE  = regexp.MustCompile(`(?i)\b(?:maybe|might|possibly|suspected|perhaps|unlikely|unknown)\b|expired\s*\?`)
	simulatedRE  = regexp.MustCompile(`(?i)\bsimulat(?:ed|ion)\b|\bfault[-_ ]?inject\w*|\b(?:chaos|drill)\b`)
)

// statedExpiry reads free message text. drill is a structured field that
// already marked the record as a fault drill. ok is false for a drill that
// states no expiry: such a record cannot be classified safely.
func statedExpiry(text string, drill bool) (investigation.Expiry, bool) {
	expiry := investigation.ExpiryNone
	if expiredRE.MatchString(text) && !notExpiredRE.MatchString(text) && !uncertainRE.MatchString(text) {
		expiry = investigation.ExpiryReported
	}
	if drill || simulatedRE.MatchString(text) {
		if expiry == investigation.ExpiryNone {
			return investigation.ExpiryNone, false
		}
		expiry = investigation.ExpirySimulated
	}
	return expiry, true
}
