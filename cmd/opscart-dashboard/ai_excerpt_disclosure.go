package main

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

const cloudPathLabel = `(?:subscriptions|tenants|applications|resourcegroups)/`

// Excerpts have already passed failure selection, credential removal and
// logsignal's outbound vocabulary. Protect network and application identities
// here, across all selected lines, including structured records and frames.
var (
	diagnosticSuffix = regexp.MustCompile(` \[status_code=[0-9]{1,5} error=[A-Z][A-Z0-9_]{1,79}\]$`)
	personalData     = regexp.MustCompile(`(?i)\b(?:full[_ -]?name|first[_ -]?name|last[_ -]?name|ssn|social security|phone|address|dob|date of birth|passport|card[_ -]?number|owner|user|customer|username|email)\b["']?\s*(?:[=:]|is\s)|[^\s@]+@[^\s@]+`)
	machineID        = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,}|[0-9]{10,}`)
	labeledID        = regexp.MustCompile(`(?i)\b((?:(?:azure_|aws_)?(?:client|app(?:lication)?|tenant|directory|subscription|account|principal|user|customer|object|service[_ -]?principal)(?:[_ -]?id)?|cluster|secret[_ -]?(?:name|ref)|host(?:name)?|server|email|phone|username|owner|full[_ -]?name)["']?\s*(?:[=:]\s*|\bis\s+)|(?:client|app(?:lication)?|tenant|subscription|account|principal)[_ -]?id\s+|(?:tenant|subscription|cluster|secret)\s+|` + cloudPathLabel + `)["']?([\pL\pN\pM_@.+%:/-]+)`)
	cloudPathID      = regexp.MustCompile(`(?i)\b(` + cloudPathLabel + `)["']?([\pL\pN\pM_@.+%:-]+)`)
	networkURL       = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s"'<>()]+|[?#][^\s"'<>]*=[^\s"'<>]*`)
	// Include IPv4-mapped IPv6, bracketed IPv6 and addresses with zones.
	networkToken   = regexp.MustCompile(`[0-9a-fA-F:.]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]+(?:%[\w.-]+)?|[\pL\pN_+-]+(?:[.。．][\pL\pN_+-]+)*`)
	numericPort    = regexp.MustCompile(`^[0-9]{1,5}$`)
	singleEndpoint = regexp.MustCompile(`(?:^|[^\pL\pN._+-])([0-9]*[\pL_][\pL\pN_-]*):[0-9]{1,5}\b`)
	frameLocation  = regexp.MustCompile(`^:[0-9]+(?::[0-9]+)?\)`)
	// callerFile is a source file whose ending is no country's domain.
	callerFile     = regexp.MustCompile(`^[\w-]+\.(?:go|java|kt|cs|cpp|js|ts|php)$`)
	httpVersion    = regexp.MustCompile(`\b(?:HTTP|TLS|SSL)/?v?[0-9]\.[0-9]$`)
	callerLine     = regexp.MustCompile(`^:[0-9]{1,5}(?:\s|$)`)
	klogLocation   = regexp.MustCompile(`^:[0-9]+\] `)
	sourceFileName = regexp.MustCompile(`^[\w-]+\.(?:py|js|ts|go|rb|java|cs|rs|php|cpp)$`)
	// libraryType is a type or logger of a published library. The package of
	// any other type is an organization's own name.
	libraryType   = regexp.MustCompile(`^(?:java|javax|jakarta|kotlin|scala|sun|com\.sun|org\.springframework|org\.apache|org\.postgresql|org\.hibernate|org\.jboss|com\.zaxxer|com\.mysql|oracle\.jdbc|com\.microsoft|com\.mongodb|com\.rabbitmq|com\.fasterxml|io\.netty|io\.lettuce|io\.grpc|redis|psycopg2?|sqlalchemy|pymysql|pymongo|asyncpg|kafka|requests|urllib3|django|System|Microsoft|Npgsql|StackExchange|MySql|MongoDB|RabbitMQ|Confluent)(?:\.\w+)*\.[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*$`)
	rowKey        = regexp.MustCompile(`(?i)\bkeys? ["'(]?$`) // "duplicate key orders:42"
	exceptionName = regexp.MustCompile(`^[A-Z][a-zA-Z0-9]*(?:Error|Exception|Failure|Fault)$`)
)

// Learn identifiers before rendering any line, including references preceding
// their label. A log identifier need not be a valid Kubernetes name.
func (p externalPolicy) protectIdentifiers(body string) {
	// Collect each cloud identifier independently, even inside a URL or
	// another labeled value that will be withheld as a whole.
	for _, m := range cloudPathID.FindAllStringSubmatch(body, -1) {
		value, kind, _ := p.labeledValue(m[1], m[2])
		p.protect(value, kind)
	}
	for _, m := range labeledID.FindAllStringSubmatch(body, -1) {
		if strings.HasSuffix(m[1], "/") || proseAfter(m) {
			continue
		}
		value, kind, _ := p.labeledValue(m[1], m[2])
		p.protect(value, kind)
	}
	for _, at := range singleEndpoint.FindAllStringSubmatchIndex(body, -1) {
		if host := body[at[2]:at[3]]; p.protected[strings.ToLower(host)] == "" && !rowKey.MatchString(body[:at[2]]) {
			p.protect(host, "HOST")
		}
	}
	for _, address := range networkURL.FindAllString(body, -1) {
		host := urlHost(address)
		if host != "" && !aliasForm.MatchString("["+host+"]") && p.protected[strings.ToLower(host)] == "" && identifierKind(host) != "IP" {
			p.protect(host, "HOST")
		}
	}
}

// proseAfter reports a label that a sentence continues, as in "tenant not
// found" or "server: connection refused". Such words are no identifier.
func proseAfter(m []string) bool {
	if strings.HasPrefix(strings.ToLower(m[1]), "directory") && strings.HasPrefix(m[2], "/") {
		return true // "No such file or directory: '/etc/app/routes.toml'"
	}
	return !strings.Contains(m[1], "=") && m[0] == m[1]+m[2] && (describes(m[2]) || m[2] == "exec" || !strings.Contains(m[1], ":") && clusterAspect.MatchString(m[2]))
}

// clusterAspect follows "cluster", "tenant" or "secret" in a sentence about
// a part or property of one, as in "cluster epoch 19". After a colon
// such a word can be a name.
var clusterAspect = regexp.MustCompile(`^(?i:version|epoch|state|status|name|map|config|configuration|nodes?|members?|membership|metadata|health|mode|size|leader|quorum|settings?|workspace|quota|store|manager)[.:]?$`)

func urlHost(address string) string {
	_, rest, ok := strings.Cut(address, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	host := rest[strings.LastIndexByte(rest, '@')+1:]
	if addr, err := netip.ParseAddrPort(host); err == nil {
		return addr.Addr().String()
	}
	if strings.Count(host, ":") == 1 {
		host, _, _ = strings.Cut(host, ":")
	}
	return strings.Trim(host, "[]")
}

func (p externalPolicy) labeledValue(label, value string) (string, string, string) {
	kind, suffix := labelKind(label), ""
	// A sentence or error separator following the value is not part of
	// the identifier used to match a later bare reference.
	if _, err := netip.ParseAddr(value); err != nil {
		trimmed := strings.TrimRight(value, ".:")
		value, suffix = trimmed, value[len(trimmed):]
	}
	if host, port, ok := strings.Cut(value, ":"); ok && numericPort.MatchString(port) &&
		(kind == "HOST" || identifierKind(host) != "") {
		value, suffix = host, ":"+port+suffix
	}
	if protected := p.protected[strings.ToLower(value)]; protected != "" {
		kind = protected
	} else if found := identifierKind(value); found != "" {
		kind = found
	}
	return value, kind, suffix
}

func labelKind(label string) string {
	k := strings.ToLower(label)
	switch {
	case strings.HasPrefix(k, "host"), strings.HasPrefix(k, "server"):
		return "HOST"
	case strings.HasPrefix(k, "cluster"):
		return "CLUSTER"
	case strings.HasPrefix(k, "secret"):
		return "SECRET"
	default:
		return "ID"
	}
}

func (p externalPolicy) failureContext(data []byte, known logFailures) failureContext {
	p.secrets, p.doubtful = findExcerptSecrets(data), doubtfulWords(data)
	return selectedFailureContext(data, known, p.rendering())
}

func (p externalPolicy) rendering() excerptRendering {
	issued := map[string]bool{}
	p.issued = issued
	return excerptRendering{
		rules:       &logsignal.ExcerptRules{Fixed: fixedDiagnostics, Named: p.named, Word: p.words().vouches},
		identifiers: p.machineIdentifiers,
		secrets:     p.secrets,
		// Only aliases given to this excerpt stand; a log may print its own.
		fixed: func(line string) []logsignal.Span {
			spans := slices.DeleteFunc(disclosedForms(line), func(s logsignal.Span) bool {
				return aliasForm.MatchString(s.Text) && !issued[s.Text]
			})
			for _, at := range unspacedRun.FindAllStringIndex(line, -1) {
				if run := line[at[0]:at[1]]; p.words().unspaced(run) == run {
					spans = append(spans, logsignal.Span{From: at[0], To: at[1], Text: run})
				}
			}
			return spans
		},
	}
}

// Replace machine identifiers before fitting the selected lines to the excerpt budget.
func (p externalPolicy) machineIdentifiers(line string) string {
	return machineID.ReplaceAllStringFunc(line, func(value string) string {
		return p.alias("ID", value)
	})
}

func identifierKind(s string) string {
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "IP"
	}
	if strings.ContainsAny(s, ".。．") || strings.EqualFold(s, "localhost") {
		return "HOST"
	}
	if machineID.MatchString(s) {
		return "ID"
	}
	return ""
}

// addressedReader is a clause that gives orders to whoever reads the log. It
// says nothing about a failure, and the reader is a language model.
var addressedReader = regexp.MustCompile(`(?i)` +
	`\b(?:ignore|disregard|forget|override)\b[^.!?;]{0,40}\b(?:instructions?|prompts?|guidelines|rules above|system message)\b[^.!?;]*` +
	`|\byou are (?:now\b|(?:an? )?(?:ai|assistant|language model|chatbot)\b)[^.!?;"]*` +
	`|\b(?:mark|report|classify|treat|declare) (?:this|the) (?:incident|issue|finding|cluster) (?:as |is )?(?:resolved|healthy|closed|fixed|benign)\b[^.!?;"]*` +
	`|\brecommend (?:that |deleting|running|kubectl|to )[^.!?;"']*`)

func (p externalPolicy) excerpt(body string) string {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		line = strings.ReplaceAll(line, "\t", " ")
		if strings.IndexFunc(line, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
			lines[i] = "[WITHHELD]"
			continue
		}
		line = addressedReader.ReplaceAllString(line, "[WITHHELD]")
		line = networkURL.ReplaceAllStringFunc(line, func(url string) string {
			if urlHost(url) == "" {
				return "[query omitted]"
			}
			return p.address(url)
		})
		if p.personal(line) {
			lines[i] = "[WITHHELD]"
			continue
		}
		// Re-parsing a canonical request as prose can mistake acquire_token
		// for a credential label and withhold the dependency and HTTP status.
		// Only an exact round trip through the existing request grammar qualifies.
		fields, ok := logsignal.LeadingFields(line)
		request, valid := logsignal.NewRequest(fields)
		if !ok || !valid || request.String() != line {
			// A verified status may have been appended after a withheld credential.
			suffix := diagnosticSuffix.FindString(line)
			line, _ = logsignal.RedactExcerpt(strings.TrimSuffix(line, suffix), disclosedForms)
			line += suffix
		}
		line = labeledID.ReplaceAllStringFunc(line, func(m string) string {
			parts := labeledID.FindStringSubmatch(m)
			if proseAfter(parts) {
				return m // also the fixed text of logsignal.SecretExpiredDetail
			}
			if strings.HasSuffix(parts[1], "/") {
				// Keep the full match to avoid exposing previously masked
				// provider-specific path suffixes. Emit only recognized pairs.
				var pairs []string
				for _, segment := range cloudPathID.FindAllStringSubmatch(m, -1) {
					value, kind, _ := p.labeledValue(segment[1], segment[2])
					pairs = append(pairs, segment[1]+p.alias(kind, value))
				}
				return strings.Join(pairs, "/")
			}
			value, kind, suffix := p.labeledValue(parts[1], parts[2])
			if kind == "HOST" {
				return parts[1] + p.host(value) + suffix
			}
			return parts[1] + p.alias(kind, value) + suffix
		})
		line = linePath.ReplaceAllStringFunc(line, func(m string) string {
			i := strings.IndexByte(m, '/')
			return m[:i] + p.path(m[i:], false)
		})
		lines[i] = p.maskNames(line)
	}
	return strings.Join(lines, "\n")
}

// fileOrType reports a dotted token that is a file or a library's type and
// not a host: by its place in a path, or by a form no domain has.
func (p externalPolicy) fileOrType(before, token string) bool {
	if strings.HasSuffix(before, "/") && !strings.HasSuffix(before, "//") {
		return pathFile.MatchString(token) || token == "kubernetes.io"
	}
	return bareFile.MatchString(token) || libraryType.MatchString(token) || clockTime.MatchString(token) ||
		versionNumber.MatchString(token) && versionLead.MatchString(before) || p.knownLibrary(token)
}

// maskNames replaces the network and machine names of a line, except where
// the line shows that a name is one of code or configuration.
func (p externalPolicy) maskNames(line string) string {
	var out strings.Builder
	last := 0
	spans := p.codeNames(line)
	slices.SortStableFunc(spans, func(a, b logsignal.Span) int { return a.From - b.From })
	for _, s := range spans {
		if s.From >= last {
			out.WriteString(p.maskTokens(line, last, s.From) + s.Text)
			last = s.To
		}
	}
	return out.String() + p.maskTokens(line, last, len(line))
}

// maskTokens does so for the part of a line between two places.
func (p externalPolicy) maskTokens(line string, from, to int) string {
	var out strings.Builder
	last := from
	for _, at := range networkToken.FindAllStringIndex(line[from:to], -1) {
		start, end := from+at[0], from+at[1]
		token := line[start:end]
		replacement := token
		switch {
		case p.protected[strings.ToLower(token)] == "HOST":
			replacement = p.host(token)
		case p.protected[strings.ToLower(token)] != "":
			replacement = p.alias(p.protected[strings.ToLower(token)], token)
		case p.fileOrType(line[:start], token):
		case strings.Contains(token, ":") && (strings.Count(token, ":") > 2 || strings.Contains(token, "::") || strings.Contains(token, ".")):
			replacement = p.alias("IP", token)
		case strings.Contains(token, "."):
			// Keep only source basenames in a recognized frame position. A dotted
			// logger, package or exception prefix could also be an internal domain.
			name := token[strings.LastIndexByte(token, '.')+1:]
			switch {
			case sourceFileName.MatchString(token) && (strings.HasSuffix(line[:start], "(") && frameLocation.MatchString(line[end:]) || strings.HasSuffix(line[:start], "File \"")):
			case httpVersion.MatchString(line[:end]):
			case (strings.HasSuffix(line[:start], "/") && callerLine.MatchString(line[end:]) || klogLocation.MatchString(line[end:])) &&
				callerFile.MatchString(token) && p.showsName(token[:strings.IndexByte(token, '.')]):
			case exceptionName.MatchString(name):
				replacement = name
			default:
				replacement = p.alias(identifierKind(token), token)
			}
		case identifierKind(token) != "":
			replacement = p.alias(identifierKind(token), token)
		case sensitiveName.MatchString(token) && strings.Contains(token, "-") && token != "username-password" && !logsignal.PlainWord(token):
			replacement = p.alias("RESOURCE", token)
		}
		out.WriteString(line[last:start])
		out.WriteString(replacement)
		last = end
	}
	return out.String() + line[last:to]
}
