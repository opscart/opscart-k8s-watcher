package main

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Balanced disclosure. A finished excerpt holds an alias for every address
// and login the policy recognized. This is the one place that shows part of
// one: 10.111.x.x [IP-1] or dev*** [USER-1] instead of the alias. What the
// policy did not recognize as an address or a login cannot get here.

const (
	maxMaskScopes = 64
	maxMasks      = 512 // of one investigation; later ones keep their alias
)

// identifierMasks numbers the addresses and logins of each investigation. It
// lives in memory and holds aliases and masked forms, never an original.
type identifierMasks struct {
	mu     sync.Mutex
	scopes map[string]*scopeMasks
	order  []string // oldest first
}

type scopeMasks struct {
	partial map[string]string // by alias; empty when nothing of it is shown
	label   map[string]string // by alias, given when it is first sent
	count   map[string]int    // by kind
}

func newIdentifierMasks() *identifierMasks {
	return &identifierMasks{scopes: map[string]*scopeMasks{}}
}

func (m *identifierMasks) note(scope, alias, partial string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.scopes[scope]
	if s == nil {
		if len(m.order) == maxMaskScopes {
			delete(m.scopes, m.order[0])
			m.order = m.order[1:]
		}
		s = &scopeMasks{map[string]string{}, map[string]string{}, map[string]int{}}
		m.scopes[scope], m.order = s, append(m.order, scope)
	}
	if _, known := s.partial[alias]; (known || len(s.partial) < maxMasks) && s.partial[alias] == "" {
		s.partial[alias] = partial
	}
}

// hide withdraws the partial form of an alias.
func (m *identifierMasks) hide(scope, alias string) {
	m.note(scope, alias, "")
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.scopes[scope]; s != nil && s.partial[alias] != "" {
		s.partial[alias] = ""
	}
}

// render shows each noted alias of a finished text as its partial form and
// its number within the investigation.
func (m *identifierMasks) render(scope, text string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.scopes[scope]
	if s == nil {
		return text
	}
	var out strings.Builder
	last := 0
	for _, at := range aliasForm.FindAllStringIndex(text, -1) {
		alias := text[at[0]:at[1]]
		partial, noted := s.partial[alias]
		if !noted {
			continue
		}
		label := s.label[alias]
		if label == "" {
			kind, _, _ := strings.Cut(alias[1:], "_")
			s.count[kind]++
			label = "[" + kind + "-" + strconv.Itoa(s.count[kind]) + "]"
			s.label[alias] = label
		}
		out.WriteString(text[last:at[0]])
		if inPath := strings.HasPrefix(alias, "[USER_") && strings.HasSuffix(text[:at[0]], "/"); partial != "" && !inPath {
			out.WriteString(partial + " ")
		}
		out.WriteString(label)
		last = at[1]
	}
	return out.String() + text[last:]
}

var privateNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

// partialAddress keeps the first two parts of an RFC 1918 IPv4 address and
// nothing of any other.
func partialAddress(value string) string {
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() {
		return ""
	}
	for _, network := range privateNetworks {
		if network.Contains(addr) {
			b := addr.As4()
			return strconv.Itoa(int(b[0])) + "." + strconv.Itoa(int(b[1])) + ".x.x"
		}
	}
	return ""
}

// partialLogin keeps the start of a login made of nothing but words for
// roles, stages and functions, and never all of it. Any other login could be
// a person or a customer and shows nothing.
func partialLogin(name string) string {
	if !operationalLogin(name) {
		return ""
	}
	switch n := utf8.RuneCountInString(name); {
	case n < 2:
		return ""
	case n < 4:
		return name[:1] + "**"
	case n < 6:
		return name[:2] + "***"
	}
	return name[:3] + "***"
}

var (
	loginParts = regexp.MustCompile(`^[a-z]+(?:[-_]?[a-z]+)*(?:[-_]?\d{1,3})?$`)
	loginWords = func() map[string]bool {
		words := map[string]bool{}
		for word := range strings.FieldsSeq(`
			user usr admin administrator root superuser owner app application api svc service server client worker job batch cron bot agent system sys sa
			db dba database postgres mysql redis oracle mongo reader writer readonly readwrite read write ro rw replica replication replicator backup
			monitor monitoring metrics exporter migration migrations migrator deploy deployer ci test guest default public operator ops
			dev development stage staging prod production preprod qa uat sandbox local
			billing payment payments order orders inventory shipping catalog report reports reporting auth search notification notifications web frontend
			backend gateway data analytics audit cache queue event events store checkout product products finance stock warehouse support`) {
			words[word] = true
		}
		return words
	}()
)

func operationalLogin(name string) bool {
	name = strings.ToLower(name)
	if !loginParts.MatchString(name) {
		return false
	}
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' || r >= '0' && r <= '9' }) {
		if !loginWords[part] && !joinedLoginWords(part) {
			return false
		}
	}
	return true
}

// joinedLoginWords reports a word such as "devuser". Words of two letters do
// not count: too many names are spelled with them.
func joinedLoginWords(s string) bool {
	if s == "" {
		return true
	}
	for n := 3; n <= len(s); n++ {
		if loginWords[s[:n]] && joinedLoginWords(s[n:]) {
			return true
		}
	}
	return false
}
