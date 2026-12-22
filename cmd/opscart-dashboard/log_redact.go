package main

import "github.com/opscart/opscart-k8s-watcher/pkg/logsignal"

// Credential reasons reported when part of a diagnostic sentence is withheld.
const (
	withheldPrivateKey = logsignal.WithheldPrivateKey
	withheldBoundary   = logsignal.WithheldBoundary
)

// redactDiagnosticText masks credentials in one line of an AI excerpt with
// the redactor local analysis uses, so both apply the same rules.
func redactDiagnosticText(text string) (string, []string) { return logsignal.RedactCredentials(text) }
