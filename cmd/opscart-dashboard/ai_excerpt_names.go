package main

import (
	"regexp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Names of code and configuration, recognized by their place in a line. A
// dotted name may be a host's as well, so none is kept for its look: the
// line must show that it is a type, a logger or a setting.

const (
	dottedType = `(?:[A-Za-z_]+\.)+[A-Z]\w*(?:[$+]\w+)*`
	raisedLead = `^(?:Caused by: |Suppressed: |Unhandled exception\.? |Exception in thread "[^"]*" |[^\s]{0,12}-+> |(?:fail|crit|warn|info|dbug): )*`
	logLevel   = `\b(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|SEVERE|CRITICAL)\]?:?`
)

// typeForms are the places of a type; group 1 is its name.
var typeForms = []*regexp.Regexp{
	regexp.MustCompile(raisedLead + `(` + dottedType + `)(?:\[\d+\])?(?:: |:?$| \()`),
	// level, process, thread and logger, before the mark that ends a header
	regexp.MustCompile(logLevel + `\s+(?:\d{1,7}\s+)?(?:-{2,3}\s+)?(?:\[+[^\]]*\]+\s+){0,3}(` + dottedType + `)\s*(?: : | - |: )`),
	regexp.MustCompile(`(?:^|\s)(?:logger|type)="?(` + dottedType + `)`),
	regexp.MustCompile(`(?:ClassNotFoundException|NoClassDefFoundError|TypeLoadException|load main class):? ((?:\w+[./])+[A-Z]\w*)`),
}

var (
	frameForm = regexp.MustCompile(`^\s*at (?:async |new )*([\w$.<>/@~\x60+-]+)\((?:[\w$-]+\.\w+:\d+(?::\d+)?|Native Method)\)`)
	// optionForms are the places of a program's flag or directive. It is
	// often a mistyped one, so one known part of the name is enough.
	optionForms = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:unknown|unrecognized|unsupported|invalid|deprecated|duplicate) (?:directive|flag|option)s?:? \\?["'\x60]?(-{0,2}[a-z][\w.-]*\w)`),
		regexp.MustCompile(`(?i)\bflag provided but not defined: (-{1,2}[a-z][\w.-]*\w)`),
	}
	// settingForms are the places of a setting, option, permission or
	// program; group 1 is its name.
	settingForms = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:unknown|unrecognized|unsupported|invalid|missing|undefined|deprecated|duplicate|required) (?:field|property|parameter|setting|argument|command|attribute|module|plugin)s?:? \\?["'\x60]?-{0,2}([a-z][\w.-]*\w)`),
		regexp.MustCompile(`(?i)\bfield ["'\x60]?([a-z][\w.-]*\w)["'\x60]? (?:not found|is required|must be|cannot be|does not exist|has)\b`),
		regexp.MustCompile(`(?i)\b(?:placeholder|property|setting|option|parameter|arg|argument|module|bean|connection string|environment variable)(?: with name| named| called)? ["'\x60]([a-z_][\w.-]*\w)["'\x60]`),
		regexp.MustCompile(`\bNo module named '([a-z]\w+)'`),
		regexp.MustCompile(`\$\{([A-Za-z_][\w.-]*\w)\}`),
		regexp.MustCompile(`\b(?:members: |validation failed for |reading |setting )["']([A-Za-z_]\w+)["']`),
		regexp.MustCompile(`(?:^|\s)([A-Za-z][\w-]*(?:\.[\w-]+)+) (?:must (?:be|lie|not)|is not set|is required|cannot be)\b`),
		regexp.MustCompile(`(?:^|[\s,(])([A-Za-z][\w-]*(?:\.[\w-]+)+)=\w`),
		regexp.MustCompile(`\b((?:[a-z][\w-]*\.)+(?:ms|bytes|size|timeout|interval|mode|enabled|count|limit|retries|records|seconds))\b`),
		regexp.MustCompile(`(?i)\b(?:permissions?|scopes?|action|perform):? ["'\x60]?([a-z][\w-]*(?:[.:][\w-]+)+)`),
		regexp.MustCompile(`\bhave ([a-z][\w-]*(?:\.[\w-]+){2,}) access\b`),
		regexp.MustCompile(`(?i)\b(?:the|allows the) ([a-z][\w-]*:[a-z][\w-]*) action\b`),
		regexp.MustCompile(`\b(?:collection|table|relation|topic|index): ["'\x60]?([a-z][\w-]*(?:\.[\w-]+)+)`),
		regexp.MustCompile(`(?:^|: )([a-z][\w.-]*\w): (?:command )?not found\b`),
	}
	// ownedName is a word after what it names. A general business word there
	// is the name of someone's namespace or account, not part of a sentence.
	ownedName = regexp.MustCompile(`(?i)\b(?:namespace|tenant|user|username|customer|client|organi[sz]ation|company|app|application|login|principal|for service|service account)[ =:]+["'\x60]?([a-z][\w-]*)`)
	// sharedLibrary is a library by its file name.
	sharedLibrary = regexp.MustCompile(`^lib[a-z][\w+-]{1,40}\.so(?:\.\d{1,3}){0,3}$`)
	// hostEnd is a last label that names a network rather than a setting.
	hostEnd = regexp.MustCompile(`(?i)\.(?:internal|local|localdomain|localhost|lan|corp|intranet|home|private|svc|cluster|test|example|invalid|com|net|org|io|dev|app|cloud|edu|gov|biz|info|co|ai|sh|eu|de|uk|us|fr|es|it|jp|cn|in|nl|ch)$`)
	// clockTime and versionNumber are what a time and a version leave when
	// a line is searched for addresses.
	clockTime     = regexp.MustCompile(`^\d{0,2}(?::\d{2}){1,2}\.\d{1,9}$`)
	versionNumber = regexp.MustCompile(`^\d{1,4}(?:\.\d{1,6}){1,2}$`)
)

// codeNames finds the types, loggers and settings a finished line names,
// with what stands for each outside the cluster. Until a trace is read its
// types must stay whole, so the rules for raw lines use settingNames alone.
func (p externalPolicy) codeNames(line string) []logsignal.Span {
	var out []logsignal.Span
	if at := frameForm.FindStringSubmatchIndex(line); at != nil {
		return p.frameName(line, at[2], at[3])
	}
	for _, re := range typeForms {
		for _, at := range re.FindAllStringSubmatchIndex(line, -1) {
			if name := line[at[2]:at[3]]; !p.guarded(name) && !hostEnd.MatchString(name) {
				out = append(out, logsignal.Span{From: at[2], To: at[3], Text: p.typeName(name)})
			}
		}
	}
	return append(out, p.settingNames(line)...)
}

func (p externalPolicy) settingNames(line string) []logsignal.Span {
	var out []logsignal.Span
	if p.masks != nil {
		for _, at := range ownedName.FindAllStringSubmatchIndex(line, -1) {
			name := strings.ToLower(line[at[2]:at[3]])
			if logsignal.Inflected(name, businessWords) && !(excerptWords{}).vouches(name) {
				out = append(out, logsignal.Span{From: at[2], To: at[3], Text: "[REDACTED]"})
			}
		}
	}
	for i, re := range slices.Concat(optionForms, settingForms) {
		for _, at := range re.FindAllStringSubmatchIndex(line, -1) {
			if name := line[at[2]:at[3]]; p.settingName(name, i < len(optionForms)) {
				out = append(out, logsignal.Span{From: at[2], To: at[3], Text: name})
			}
		}
	}
	return out
}

// guarded reports a name that is, or holds, an identifier learned elsewhere
// in the excerpt.
func (p externalPolicy) guarded(name string) bool {
	if p.protected[strings.ToLower(name)] != "" {
		return true
	}
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '.' || r == '/' || r == ':' }) {
		if p.protected[strings.ToLower(part)] != "" {
			return true
		}
	}
	return false
}

// typeName is a type without its package, which can name an organization;
// that of a published library is kept. One that is not called an exception is
// shown only when its words are known: it can be named after a customer.
func (p externalPolicy) typeName(name string) string {
	if libraryType.MatchString(name) {
		return name
	}
	simple := name[strings.LastIndexAny(name, "./")+1:]
	if !exceptionName.MatchString(simple) && !p.showsName(simple) {
		return p.alias("TYPE", name)
	}
	return simple
}

func (p externalPolicy) showsName(name string) bool {
	return !private(name) && p.words().vouches(name)
}

// frameName is the method of a stack frame: whole for a published library,
// an alias for the application's own, whose file and line are shown.
func (p externalPolicy) frameName(line string, from, to int) []logsignal.Span {
	name := line[from:to]
	name = name[strings.LastIndexByte(name, '/')+1:] // after a JVM module
	class := name[:max(strings.LastIndexByte(name, '.'), 0)]
	switch {
	case !strings.Contains(class, "."), p.guarded(name):
		return nil
	case !libraryType.MatchString(strings.ReplaceAll(class, "$", ".")):
		name = p.alias("TYPE", name)
	}
	return []logsignal.Span{{From: from, To: to, Text: name}}
}

// settingName reports a name every part of which is a known word. An option
// without dots needs only one, as "enable-turbo" has.
func (p externalPolicy) settingName(name string, option bool) bool {
	if len(name) > 80 || p.guarded(name) || private(name) || logsignal.NamesCredential(name) || p.secrets.has(name) || hostEnd.MatchString(name) {
		return false
	}
	known, words := p.words().parts(strings.TrimLeft(name, "-"))
	return words > 0 && known == words || option && known > 0 && words <= 4 && !strings.Contains(name, ".")
}

func (p externalPolicy) words() excerptWords {
	return excerptWords{balanced: p.masks != nil, doubtful: p.doubtful}
}
