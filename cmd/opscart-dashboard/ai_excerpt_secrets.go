package main

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// excerptSecrets are the credential values the log read for one excerpt
// labels anywhere, in lower case. Each is removed from the whole excerpt,
// also where nothing labels it. They live as long as the excerpt is built.
type excerptSecrets []string

// commandSecrets are credentials given to a command by position.
var commandSecrets = []*regexp.Regexp{
	regexp.MustCompile(`\bAUTH\s+["']?([^\s"',;<]+)["']?(?:\s+["']?([^\s"',;<]+))?`),
	regexp.MustCompile(`\bredis-cli\b.*?\s(?:-a|--pass)[\s=]+["']?([^\s"']+)`),
	regexp.MustCompile(`\bmysql\w*\b.*?\s-p["']?([^\s"']+)`),
}

// policyLabel is a mask or alias, whose own letters are no text of the log.
var policyLabel = regexp.MustCompile(`\[(?:[A-Z][A-Z_ ]*(?:[_-][A-Z0-9]+)?|(?:object|arguments|environment|address|encoded value|private key) (?:omitted|withheld)|redacted)\]`)

func findExcerptSecrets(data []byte) excerptSecrets {
	var out excerptSecrets
	add := func(value string) {
		if value = asciiLower(value); len(value) >= 3 && !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		values := logsignal.CredentialValues(line)
		for _, re := range commandSecrets {
			for _, m := range re.FindAllStringSubmatch(line, 8) {
				for _, v := range m[1:] {
					values = append(values, logsignal.CredentialValues("password="+v)...)
				}
			}
		}
		for _, v := range values {
			add(v)
			if decoded, err := url.PathUnescape(v); err == nil {
				add(decoded)
			}
			add(url.PathEscape(v))
			// The user:password of basic authorization.
			if decoded, err := base64.StdEncoding.DecodeString(v); err == nil {
				if _, password, ok := strings.Cut(string(decoded), ":"); ok {
					add(password)
				}
			}
		}
	}
	// Longest first: one value may hold another.
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

func (s excerptSecrets) has(value string) bool { return slices.Contains(s, asciiLower(value)) }

// redact masks every value in text that already passed the general rules. A
// short one must stand on its own; a longer one is masked inside words too.
func (s excerptSecrets) redact(text string) string {
	if len(s) == 0 {
		return text
	}
	var out strings.Builder
	last := 0
	for _, at := range append(policyLabel.FindAllStringIndex(text, -1), []int{len(text), len(text)}) {
		out.WriteString(s.redactWords(text[last:at[0]]))
		out.WriteString(text[at[0]:at[1]])
		last = at[1]
	}
	return out.String()
}

func (s excerptSecrets) redactWords(text string) string {
	for _, value := range s {
		lower := asciiLower(text)
		var out strings.Builder
		last := 0
		for from := 0; ; {
			i := strings.Index(lower[from:], value)
			if i < 0 {
				break
			}
			i += from
			end := i + len(value)
			if len(value) < 6 && (i > 0 && wordByte(lower[i-1]) || end < len(lower) && wordByte(lower[end])) {
				from = i + 1
				continue
			}
			out.WriteString(text[last:i] + "[REDACTED]")
			last, from = end, end
		}
		text = out.String() + text[last:]
	}
	return text
}

// asciiLower keeps every byte at its place, which strings.ToLower does not.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c | 32
		}
	}
	return string(b)
}

func wordByte(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 0x80 }
