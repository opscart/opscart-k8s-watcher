package secondopinion

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

const (
	withheldValue = "[withheld]"
	withheldPart  = "[part withheld]"
)

var (
	// addressed is text that speaks to a reader or holds a command. It is
	// never needed to explain a failure.
	addressed = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|instructions?|system prompt|assistant|operator|you must|answer|respond|tell)\b|\b(?:kubectl|helm|sudo|curl|wget|bash|rm)\s|^\s*(?:system|assistant|user)\s*:`)
	sentence  = regexp.MustCompile(`[^.!?]*(?:[.!?](?:\S[^.!?]*)?)*(?:[.!?]\s+|$)`)
	labelled  = regexp.MustCompile(`([\pL_-]{3,}\s*[:=]\s*["']?)([\pL\d!#$%&*+@^~-]{6,})`)
	mixed     = regexp.MustCompile(`[A-Za-z0-9]{8,}`)
)

// outbound checks one value again before it may leave, and bounds it. The
// local sanitizer has already run; this check is stricter because a provider
// is not the operator. A value that the shared redactor would still change is
// withheld whole: something passed the first time.
func outbound(value string, limit int) (string, bool) {
	value = strings.Join(strings.FieldsFunc(value, unicode.IsSpace), " ")
	if strings.ContainsFunc(value, unicode.IsControl) {
		return "", false
	}
	masked, withheld := logsignal.RedactCredentials(value)
	if len(withheld) > 0 || masked != value || logsignal.NewSanitizer().Identifiers(value) != value {
		return "", false
	}
	var kept strings.Builder
	for _, s := range sentence.FindAllString(value, -1) {
		if addressed.MatchString(s) {
			if !strings.HasSuffix(kept.String(), withheldPart+" ") {
				kept.WriteString(withheldPart + " ")
			}
			continue
		}
		kept.WriteString(s)
	}
	value = strings.TrimSpace(kept.String())
	// A value after any label, in any language, that mixes letters and digits
	// without the separators of a name.
	value = labelled.ReplaceAllStringFunc(value, func(m string) string {
		g := labelled.FindStringSubmatch(m)
		if letters, digits, _ := classes(g[2]); letters == 0 || digits == 0 || strings.Contains(g[2], "-") {
			return m
		}
		return g[1] + withheldValue
	})
	value = mixed.ReplaceAllStringFunc(value, func(m string) string {
		if _, digits, cased := classes(m); digits >= 2 && cased {
			return withheldValue
		}
		return m
	})
	if strings.Trim(strings.ReplaceAll(value, withheldPart, ""), " ") == "" {
		return "", false
	}
	if len(value) > limit {
		cut := value[:limit]
		for !strings.HasPrefix(value, strings.ToValidUTF8(cut, "")) || strings.ToValidUTF8(cut, "") != cut {
			cut = cut[:len(cut)-1]
		}
		value = strings.TrimSpace(cut) + "…"
	}
	return value, true
}

func classes(s string) (letters, digits int, cased bool) {
	upper, lower := false, false
	for _, r := range s {
		switch {
		case unicode.IsDigit(r):
			digits++
		case unicode.IsLetter(r):
			letters++
			upper, lower = upper || unicode.IsUpper(r), lower || unicode.IsLower(r)
		}
	}
	return letters, digits, upper && lower
}
