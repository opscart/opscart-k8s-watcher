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
// interpretation never depends on the outbound policy.
//
// No function here returns a raw line. Results are fixed labels, counts,
// times, HTTP statuses and allowlisted, sanitized tokens such as exception
// type names, source file base names and resource references without user
// information or queries, with one exception for local display: an application failure carries
// the reason the application itself reported
// (investigation.FailureDetail.Reported). That text is one exception or
// error record's message, never a source line, stack trace, argument list or
// object dump. It is redacted first and bounded second (Sanitizer.Reason),
// and withheld when it cannot be made safe. Credentials are masked before a
// report is parsed (maskReport), so no parser can part a value from its label.
//
// ExcerptLine and ExcerptFrame serve the one caller allowed to transmit log
// text, the excerpt an operator has authorized. They never return source code,
// argument lists, object properties or environments.
//
// The reason belongs to the request that read the log. It is not part of
// any finding, summary or error text, it does not serialize with an
// observation, and callers must not store, cache, log or transmit it to a
// provider.
package logsignal
