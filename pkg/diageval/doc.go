// Package diageval evaluates OpsCart's local failure diagnosis against a
// corpus of sanitized incidents. It holds the incident format, the scoring
// rules and the report; it knows nothing about how a diagnosis is made. The
// caller runs each Incident through the production pipeline and hands back
// what an operator would see as an Observed value.
//
// It is test support: no production package imports it, and it reads only
// local files. See testdata/README.md for the incident format and for how to
// evaluate private incidents without adding them to the repository.
package diageval
