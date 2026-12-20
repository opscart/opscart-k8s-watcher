package main

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Java failures carry, at most, three fields into the provider excerpt: the
// exception class, the attempted operation, and a numeric status paired with
// its symbolic error. Messages, paths and frames are never forwarded; each
// field is lifted only by a strict pattern and kept only if unambiguous.

const symbolPattern = `[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+`

var (
	// "status code: 571; description: VE_ERROR_CANNOT_VERIFY_CERT" inside an exception message.
	inlineDiagnostic = regexp.MustCompile(`(?i:\bstatus(?: code)?):\s*(\d{1,5});\s*(?i:description):\s*(` + symbolPattern + `)(?:$|[\s,;.)\]])`)
	// A native library line on its own: "Status: 571 VE_ERROR_CANNOT_VERIFY_CERT".
	nativeDiagnostic = regexp.MustCompile(`^(?:[Nn]ative )?[Ss]tatus:\s*(\d{1,5})\s+(` + symbolPattern + `)$`)
	// "Failed to initialize LibraryContext": a fixed verb and a type-like name.
	failedOperation = regexp.MustCompile(`(?:[Ff]ailed|[Uu]nable|[Cc]ould not|[Cc]annot)\s+(?:to\s+)?(initiali[sz]e|instantiate|load|create|open|verify|start|register|configure)\s+(?:the\s+)?([A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+)\b`)
	// "Caused by: example.sdk.VeExceptionNative: ..." opens a native block whose
	// message is never forwarded; it is not itself a retained exception.
	nativeHeader = regexp.MustCompile(`^(?:Caused by: |Suppressed: )?(?:[a-zA-Z_$][[:word:]$]*\.)*[A-Z][a-zA-Z0-9$]*(?:Exception|Error|Failure)Native(?::|$)`)
	javaFrame    = regexp.MustCompile(`^(?:at \S|\.\.\. \d+ (?:more|common frames omitted)$)`)
)

type javaDiagnostic struct{ status, symbol string }

func (d javaDiagnostic) known() bool { return d.symbol != "" }

func newJavaDiagnostic(status, symbol string) (javaDiagnostic, bool) {
	if len(symbol) > 64 || !logsignal.SafeLabel(strings.ToLower(symbol)) {
		return javaDiagnostic{}, false
	}
	return javaDiagnostic{status, symbol}, true
}

// parseNativeDiagnostic recognizes a line that carries only a native diagnostic.
func parseNativeDiagnostic(text string) (javaDiagnostic, bool) {
	m := nativeDiagnostic.FindStringSubmatch(text)
	if m == nil {
		return javaDiagnostic{}, false
	}
	return newJavaDiagnostic(m[1], m[2])
}

// messageDiagnostic returns the inline diagnostic and operation of an exception
// message. More than one distinct value of either is ambiguous and yields none.
func messageDiagnostic(message string) (diag javaDiagnostic, operation string) {
	distinct := map[javaDiagnostic]bool{}
	for _, m := range inlineDiagnostic.FindAllStringSubmatch(message, -1) {
		if d, ok := newJavaDiagnostic(m[1], m[2]); ok {
			distinct[d] = true
			diag = d
		}
	}
	if len(distinct) != 1 {
		diag = javaDiagnostic{}
	}
	operations := map[string]bool{}
	for _, m := range failedOperation.FindAllStringSubmatch(message, -1) {
		if len(m[2]) <= 48 && logsignal.SafeLabel(strings.ToLower(m[2])) {
			operation = strings.Replace(strings.ToLower(m[1]), "initialise", "initialize", 1) + "_" + m[2]
			operations[operation] = true
		}
	}
	if len(operations) != 1 {
		operation = ""
	}
	return diag, operation
}

// parseJavaCause splits a recognized exception line into its retained label and
// the diagnostic its own message carries.
func parseJavaCause(line string) (label, operation string, diag javaDiagnostic, ok bool) {
	if strings.HasPrefix(line, `Exception in thread "`) {
		_, rest, found := strings.Cut(strings.TrimPrefix(line, `Exception in thread "`), `" `)
		if !found {
			return "", "", javaDiagnostic{}, false
		}
		line = rest
	}
	loc := javaFailure.FindStringSubmatchIndex(line)
	if loc == nil {
		return "", "", javaDiagnostic{}, false
	}
	label = line[loc[4]:loc[5]]
	if loc[2] >= 0 {
		label = line[loc[2]:loc[3]] + label
	}
	diag, operation = messageDiagnostic(line[loc[1]:])
	return label, operation, diag, true
}

// excerptEntry is one retained excerpt unit. Java causes stay structured so a
// later native status line can be attached and a repeated diagnostic moved.
type excerptEntry struct {
	text      string // complete entry unless cause is set
	cause     string
	operation string
	diag      javaDiagnostic
}

func (e excerptEntry) String() string {
	if e.cause == "" {
		return e.text
	}
	if !e.diag.known() {
		return e.cause
	}
	out := e.cause
	if e.operation != "" {
		out += " operation=" + e.operation
	}
	return out + " " + e.diag.fields()
}

func (d javaDiagnostic) fields() string {
	return fmt.Sprintf("status_code=%s error=%s", d.status, d.symbol)
}
