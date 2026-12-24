package main

import "github.com/opscart/opscart-k8s-watcher/pkg/logsignal"

const (
	aiLogSignalsSourceCurrentContainer       = "current_container"
	aiLogSignalsSourcePreviousContainer      = "previous_container"
	aiLogSignalsContainerRoleTargetContainer = "target_container"
)

// logSignalCategory is one of the fixed diagnostic signal categories. The
// frozen vocabulary and its classifier live in pkg/logsignal, the single
// local implementation; these names keep the dashboard's preview and evidence
// code in its own terms.
type logSignalCategory = logsignal.Category

const (
	logSignalToken401              = logsignal.TokenHTTP401
	logSignalExpiredCredential     = logsignal.CredentialExpired
	logSignalPanic                 = logsignal.Panic
	logSignalFatalError            = logsignal.FatalError
	logSignalUncaughtException     = logsignal.UncaughtException
	logSignalDependencyTimeout     = logsignal.DependencyTimeout
	logSignalDNSFailure            = logsignal.DNSFailure
	logSignalConnectionRefused     = logsignal.ConnectionRefused
	logSignalConnectionReset       = logsignal.ConnectionReset
	logSignalTLSFailure            = logsignal.TLSFailure
	logSignalAuthenticationFailure = logsignal.AuthenticationFailure
	logSignalAuthorizationFailure  = logsignal.AuthorizationFailure
	logSignalConfigurationError    = logsignal.ConfigurationError
	logSignalOutOfMemorySignal     = logsignal.OutOfMemory
	logSignalDiskFull              = logsignal.DiskFull
	logSignalProcessTermination    = logsignal.ProcessTermination
	logSignalApplicationStartup    = logsignal.ApplicationStartup
	logSignalServerStartup         = logsignal.ServerStartup
	logSignalGracefulShutdown      = logsignal.GracefulShutdown
	logSignalSeverityError         = logsignal.SeverityError
	logSignalSeverityWarning       = logsignal.SeverityWarning
	logSignalUnknownErrorMarker    = logsignal.UnknownErrorMarker
)

// logSignalCategoryOrder is the fixed, deterministic output order for every
// safe preview and evidence representation this file produces.
var logSignalCategoryOrder = logsignal.CategoryOrder

// classifyLogSignals inspects data locally, line by line, and returns only
// a line count and fixed category counters, each capped at the tail length —
// never a line, a captured substring, or any other value derived from the
// content itself. The caller must discard data immediately after this call
// returns (see handleAILogSignalsPreview, ai_log_signal_preview.go).
func classifyLogSignals(data []byte) (map[logSignalCategory]int, int) {
	return logsignal.Categories(data, int(investigationLogTailLines))
}

// logSignalCountBucket maps an exact, potentially volatile count to one of
// a small number of fixed buckets, per the frozen design's derived-signal
// hashing rule. Exact counts remain safe to show in a preview; only the
// stable cache/hash identity uses buckets.
func logSignalCountBucket(count int) string {
	switch {
	case count <= 0:
		return "0"
	case count == 1:
		return "1"
	case count <= 5:
		return "2-5"
	case count <= 20:
		return "6-20"
	case count <= 100:
		return "21-100"
	default:
		return ">100"
	}
}

// logSignalCount is one non-zero category's exact count, for the operator
// preview only.
type logSignalCount struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
}

// logSignalsPreview is the entire safe, exact-preview structure: every
// field is a fixed label or an integer. It is constructible only from
// fixed constants and the classifier's integer counters — see this file's
// package doc and the frozen design's privacy boundary.
type logSignalsPreview struct {
	Source           string           `json:"source"`
	ContainerRole    string           `json:"container_role"`
	LinesRequested   int64            `json:"lines_requested"`
	ByteLimit        int64            `json:"byte_limit"`
	BytesReceived    int              `json:"bytes_received"`
	RawLinesIncluded int              `json:"raw_lines_included"`
	Signals          []logSignalCount `json:"signals"`
}

func buildLogSignalsPreview(counts map[logSignalCategory]int, bytesReceived int) logSignalsPreview {
	preview := logSignalsPreview{
		Source:           aiLogSignalsSourcePreviousContainer,
		ContainerRole:    aiLogSignalsContainerRoleTargetContainer,
		LinesRequested:   investigationLogTailLines,
		ByteLimit:        investigationLogMaxBytes,
		BytesReceived:    bytesReceived,
		RawLinesIncluded: 0,
		Signals:          make([]logSignalCount, 0, len(logSignalCategoryOrder)),
	}
	for _, category := range logSignalCategoryOrder {
		if count := counts[category]; count > 0 {
			preview.Signals = append(preview.Signals, logSignalCount{Category: string(category), Count: count})
		}
	}
	return preview
}

// logSignalIsActionable reports whether category is specific enough to
// justify a paid refinement call and to be sent to the AI provider as new
// evidence. unknown_error_marker is the one exception: it is a generic
// catch-all for lines that merely look error-like, not a diagnosis — the
// preview may still safely report its local count, but it must never, by
// itself, drive a refinement or appear in provider evidence.
func logSignalIsActionable(category string) bool {
	return category != string(logSignalUnknownErrorMarker)
}

// hasActionableLogSignal reports whether signals contains at least one
// category other than unknown_error_marker.
func hasActionableLogSignal(signals []logSignalCount) bool {
	return actionableLogSignalCount(signals) > 0
}

// actionableLogSignalCount counts how many detected categories are
// actionable (i.e. not unknown_error_marker). The server computes this
// once and publishes it in the preview response (actionable_signal_count,
// can_refine) as the sole authoritative source — the browser must never
// duplicate this policy by re-deriving it from the category name itself.
func actionableLogSignalCount(signals []logSignalCount) int {
	count := 0
	for _, signal := range signals {
		if logSignalIsActionable(signal.Category) {
			count++
		}
	}
	return count
}
