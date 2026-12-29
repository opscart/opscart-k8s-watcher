package aianalysis

import (
	"errors"
	"strings"
)

// DisclosureMode is how identifiers in log excerpts are masked for a
// provider. Its zero value replaces each of them whole. Neither mode ever
// shows part of a credential.
type DisclosureMode string

const (
	DisclosureStrict   DisclosureMode = ""
	DisclosureBalanced DisclosureMode = "balanced"
)

func ParseDisclosureMode(value string) (DisclosureMode, error) {
	switch strings.TrimSpace(value) {
	case "", "strict":
		return DisclosureStrict, nil
	case "balanced":
		return DisclosureBalanced, nil
	default:
		return DisclosureStrict, errors.New("invalid OPSCART_AI_DISCLOSURE_MODE: use strict or balanced")
	}
}

func (m DisclosureMode) String() string {
	if m == DisclosureBalanced {
		return "balanced"
	}
	return "strict"
}
