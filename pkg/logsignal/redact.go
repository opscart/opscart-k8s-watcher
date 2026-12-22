package logsignal

import (
	"regexp"
	"strings"
)

// Reasons RedactCredentials reports for a part it withheld outright.
const (
	WithheldPrivateKey = "private_key"
	WithheldBoundary   = "credential_boundary_unclear"
)

const redacted = "[REDACTED]"

// Recognized credentials are redacted; the surrounding sentence, hostnames,
// ports and resource identifiers are kept. When a sensitive value's extent cannot be
// determined, the rest of the line is withheld rather than guessed.
var (
	// Encoded separators can change credential boundaries. Never decode such
	// input into the displayed text.
	unclearField = regexp.MustCompile(`(?i)%[0-9a-f]{2}|\\u00[0-9a-f]{2}|\bbasic\s+\S+`)
	opaqueValue  = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)
	pemBegin     = regexp.MustCompile(`-----BEGIN [A-Z ]*-----`)
	pemEnd       = regexp.MustCompile(`-----END [A-Z ]*-----`)

	// urlUserinfo is user information maskUserInformation should have masked.
	urlUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/\s:@"'<>]*:[^\s"'<>]*@`)
	bearerToken = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`)
	signedParam = regexp.MustCompile(`(?i)([?&#][\w.-]*(?:sig|token|secret|pass|key|credential|auth)[\w.-]*=)[^&;\s"'<>]*`)
	tokenShapes = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|\b(?:sk|pk|rk)[-_](?:live|test)?[-_]?[A-Za-z0-9]{12,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bAKIA[0-9A-Z]{16}\b`)

	// optionWord is the rest of a single-dash option that merely begins with p.
	optionWord = regexp.MustCompile(`^(?:ort|ath|arallel|rofile|roject|refix|rint|lugin|rogress|rotocol|ackage|arams?|id|ool|ersist|review|ull|ush|roxy)s?\b`)

	// proseKey is a key a sentence names. Unlike a password a bare key is one
	// word, and often a plain identifier.
	proseKey = regexp.MustCompile(`(?i)(\bkey\s+(?:is |was |of |value )?["']?)([^\s"',;()\[\]]{6,})`)
	// dumpedArgs is a dumped command line. Its values are positional, so
	// nothing in it tells a password from a key: the whole list is masked.
	dumpedArgs  = regexp.MustCompile(`(?i)(\b(?:args|argv|spawnargs|arguments|parameters|params|command|cmd)[\"']?\s*[:=]\s*)[\[({].*(?:[\])}]|$)`)
	credentials = regexp.MustCompile(`(?i)(\b(?:credentials?|login|userinfo)\s*\()[^,()]*,.*(?:\)|$)`)
	xmlSecret   = regexp.MustCompile(`(?i)(<[\w:.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|key|credential)[\w:.-]*(?:\s[^<>]*)?>).*?(</|$)`)
	// shortCode is a one-time or personal code; nationalID, bankAccount and
	// phoneNumber are values that identify a person.
	shortCode   = regexp.MustCompile(`(?i)(\b(?:pin|otp|cvv2?|cvc2?|passcode|(?:one[- ]time|verification|security) code)(?:\s+(?:is|was|code))?[\s:=#]+["']?)\d{3,8}\b`)
	nationalID  = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	bankAccount = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b`)
	phoneNumber = regexp.MustCompile(`\+\d{1,3}[ .-]?\(?\d{2,4}\)?(?:[ .-]?\d{2,4}){2,4}\b`)

	emailAddress = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	cardNumber   = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
	hexSecret    = regexp.MustCompile(`(^|[^\w:-])([0-9a-fA-F]{32,})\b`)
)

// RedactCredentials masks recognized credentials, email addresses and card
// numbers in one line of text and reports why any fragment was withheld
// outright. It recognizes forms, not every secret: a caller that shows its
// result keeps the result bounded and attributed.
func RedactCredentials(text string) (string, []string) {
	var withheld []string
	if loc := pemBegin.FindStringIndex(text); loc != nil {
		rest := text[loc[1]:]
		after := ""
		if end := pemEnd.FindStringIndex(rest); end != nil {
			after = rest[end[1]:]
		}
		text = text[:loc[0]] + "[private key withheld]" + after
		withheld = append(withheld, WithheldPrivateKey)
	}
	text, unclear, _ := maskCredentials(text)
	if loc := unclearField.FindStringIndex(text); loc != nil {
		start := loc[0]
		if text[start] == '%' || text[start] == '\\' {
			// The encoded delimiter may be inside a token, or after its value.
			start = strings.LastIndexAny(text[:start], " \t") + 1
		}
		text, unclear = text[:start]+withheldText, true
	}
	if unclear {
		withheld = append(withheld, WithheldBoundary)
	}
	text = bearerToken.ReplaceAllString(text, "${1} [REDACTED]")
	text = replaceNeeding("?&#", signedParam, text, "${1}[REDACTED]")
	text = tokenShapes.ReplaceAllString(text, "[REDACTED]")
	text = proseKey.ReplaceAllStringFunc(text, func(match string) string {
		m := proseKey.FindStringSubmatch(match)
		if !proseValue(m[2], true) {
			return match
		}
		return m[1] + redacted
	})
	text = redactStated(text)
	text = replaceNeeding("@", emailAddress, text, redacted)
	if strings.ContainsAny(text, digits) {
		text = cardNumber.ReplaceAllStringFunc(text, redactCard)
	}
	if longestWord(text) < 20 {
		return text, withheld // too short for an opaque value
	}
	text = hexSecret.ReplaceAllString(text, "${1}"+redacted)
	return opaqueValue.ReplaceAllStringFunc(text, redactOpaque), withheld
}

const digits = "0123456789"

// replaceNeeding applies a pattern that can only match text with one of the
// given characters. Most lines have none, and the search is what costs.
func replaceNeeding(chars string, pattern *regexp.Regexp, text, with string) string {
	if !strings.ContainsAny(text, chars) {
		return text
	}
	return pattern.ReplaceAllString(text, with)
}

// longestWord is the length of the longest run without a space.
func longestWord(text string) int {
	longest := 0
	for word := range strings.FieldsSeq(text) {
		longest = max(longest, len(word))
	}
	return longest
}

// redactStated masks values whose position alone says what they are.
func redactStated(text string) string {
	text = replaceNeeding("[({", dumpedArgs, text, "${1}"+omittedArguments)
	text = replaceNeeding("(", credentials, text, "${1}"+redacted+")")
	text = replaceNeeding("<", xmlSecret, text, "${1}"+redacted+"${2}")
	if !strings.ContainsAny(text, digits) {
		return text
	}
	text = shortCode.ReplaceAllString(text, "${1}"+redacted)
	text = replaceNeeding("-", nationalID, text, redacted)
	text = replaceNeeding("+", phoneNumber, text, redacted)
	return bankAccount.ReplaceAllStringFunc(text, func(match string) string {
		if n, _, _, _ := shape(match); n < 10 {
			return match
		}
		return redacted
	})
}

// proseValue reports a word shaped like a generated or chosen secret: it
// mixes letters with digits or with symbols no ordinary word holds. A key is
// often a plain identifier, so its value must also mix cases or be long.
func proseValue(word string, key bool) bool {
	word = strings.TrimRight(word, ".:!?")
	digits, letters, _, humps := shape(word)
	symbols := strings.ContainsAny(word, "!#$%^&*+=~|\\") || strings.Contains(strings.TrimLeft(word, "@"), "@")
	if strings.HasPrefix(word, "[") || letters == 0 && digits < 8 {
		return false
	}
	if key {
		return digits > 0 && (len(word) >= 20 || humps > 1 || strings.ToLower(word) != word && !typeName.MatchString(word))
	}
	return digits > 0 && !strings.Contains(word, "/") || symbols || humps > 3
}

// redactCard masks a number with the length and check digit of a payment
// card, or one printed in groups of four.
func redactCard(match string) string {
	var digits []int
	for _, r := range match {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	sum := 0
	for i := range digits {
		d := digits[len(digits)-1-i]
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	if sum%10 == 0 || cardGroups.MatchString(match) {
		return redacted
	}
	return match
}

var cardGroups = regexp.MustCompile(`^\d{4}([ -])\d{4}[ -]\d{4}[ -]\d{1,7}$`)

// Mask long mixed-alphabet blobs, including unlabelled Base64. This is a
// heuristic. Ordinary exception class names and words should stay readable.
func redactOpaque(value string) string {
	if strings.HasSuffix(value, "=") || strings.Contains(value, "+") ||
		(strings.ContainsAny(value, "0123456789") && strings.ToLower(value) != value &&
			strings.ToUpper(value) != value) {
		return "[REDACTED]"
	}
	return value
}
