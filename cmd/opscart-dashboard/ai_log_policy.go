package main

import (
	"errors"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

var errAILogTransmissionBlocked = errors.New("AI log sharing is disabled by server policy")

// Three separate decisions govern container logs. permitsLocalLogReads is
// whether this process may read them at all: OPSCART_LOGS_ENABLED and a
// configured reader. Local interpretation of bytes already read
// (pkg/logsignal, diagnoseLocalLogs) needs nothing more. permitsLogSignals and
// permitsLogExcerpts only decide what derived from logs may leave the process
// for an AI provider; they never gate local interpretation.
func (srv *server) permitsLocalLogReads() bool {
	return srv.logsEnabled && srv.podLogReader != nil
}

func (srv *server) permitsLogSignals() bool {
	return srv.logsEnabled && (srv.logTransmission == aianalysis.LogTransmissionSignals || srv.logTransmission == aianalysis.LogTransmissionExcerpts)
}

func (srv *server) permitsLogExcerpts() bool {
	return srv.logsEnabled && srv.incidentEvidenceEnabled && srv.logTransmission == aianalysis.LogTransmissionExcerpts
}

// logSharingExcluded reports a container whose log never leaves the process,
// even when the operator selects it. Local log viewing and local diagnosis do
// not consult it, and its Kubernetes state is not log content.
func logSharingExcluded(container string) bool {
	return container == istioProxyContainerName
}

// excerptContainer is the container a log excerpt names in its first line.
func excerptContainer(item aianalysis.EvidenceItem) string {
	identity, _, _ := strings.Cut(item.Details, "\n")
	return evidenceDetailFields(identity)["container"]
}

func (srv *server) permitsAIRequest(req aianalysis.AnalysisRequest) bool {
	for _, item := range req.Evidence {
		switch {
		case item.ContainerOutput && !srv.permitsLogExcerpts() && item.Type != aianalysis.EvidenceLogSignals:
			return false
		case item.Type == aianalysis.EvidenceLogSignals && (!srv.permitsLogSignals() || req.IncidentInvestigation || !validSignalRecord(item)):
			return false
		case item.Type == aianalysis.EvidenceLogExcerpt && (!srv.permitsLogExcerpts() || !req.IncidentInvestigation):
			return false
		case item.Type == aianalysis.EvidenceLogExcerpt && logSharingExcluded(excerptContainer(item)):
			return false
		// Older in-memory evidence can lack the local provenance marker.
		case item.Type == aianalysis.EvidenceObservation && item.Summary == "Container log availability" && !srv.permitsLogExcerpts():
			return false
		}
	}
	return true
}

func (srv *server) permitsCachedAI(entry warRoomAICacheEntry) bool {
	if entry.RuntimeKey != srv.aiRuntime.key() || entry.Policy != srv.disclosurePolicy() || entry.IncidentEvidence != srv.incidentEvidenceEnabled || entry.Refined && !srv.permitsLogSignals() {
		return false
	}
	return srv.permitsAIRequest(aianalysis.AnalysisRequest{
		IncidentInvestigation: entry.IncidentEvidence, Evidence: entry.Evidence,
	})
}
