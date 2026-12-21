// Package logsignal recognizes diagnostic signals in container log bytes that
// a caller has already read under its own log access rules. It is the single
// local implementation of the fixed signal categories, structured record
// parsing, token acquisition and HTTP 401 recognition, credential expiry
// recognition, structured request failure recognition and general
// application failure extraction (exceptions, tracebacks, panics and
// failure-stating error records, read by structure whether or not their
// type is known), and it turns what it recognizes into
// investigation.Observation values.
//
// The package reads no cluster, setting or provider and sends nothing
// anywhere. Whether log bytes may be read locally, and whether anything
// derived from them may be transmitted, is decided by the callers; local
// interpretation never depends on the outbound policy. No function here
// returns a raw line or an unvalidated substring of one: results are fixed
// labels, counts, times, HTTP statuses and allowlisted, sanitized tokens such
// as exception type names, source file base names and resource references
// without user information or queries.
package logsignal
