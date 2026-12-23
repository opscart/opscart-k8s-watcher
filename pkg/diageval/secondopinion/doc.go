// Package secondopinion is the synthetic prototype of a shared diagnostic
// context for the optional AI analysis: what OpsCart's local investigation
// already established, projected through an explicit allowlist into a request
// that asks a model to judge that reading instead of rediscovering it.
//
// It is evaluation code. It sends more than the dashboard is authorized to
// send, so nothing that ships may import it: no setting, query parameter or
// request field reaches it, because no binary links it. TestNotLinked and
// TestSecondOpinionStaysOutOfProduction enforce that. Using it for real
// incidents needs an approved change of the outbound data policy.
package secondopinion
