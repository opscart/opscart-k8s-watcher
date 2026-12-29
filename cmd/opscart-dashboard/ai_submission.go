package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// All production providers use the same policy, including private gateways.
// The destination digest includes the private path and is never displayed.
type aiPolicy struct {
	version        string
	destination    [32]byte
	logs, incident bool
	mode           aianalysis.LogTransmission
	disclosure     aianalysis.DisclosureMode
}

func (srv *server) disclosurePolicy() aiPolicy {
	p := aiPolicy{version: srv.aiRuntime.key(), logs: srv.logsEnabled, incident: srv.incidentEvidenceEnabled, mode: srv.logTransmission, disclosure: srv.disclosureMode}
	if provider, ok := srv.aiProvider.(interface{ DestinationKey() [32]byte }); ok {
		p.destination = provider.DestinationKey()
	}
	return p
}

// The exact body and its server-only policy binding travel together through
// both existing preview stores. The stable cache hash never grants approval.
type aiSubmission struct {
	request    aianalysis.AnalysisRequest
	disclosure aianalysis.RequestPreview
	policy     aiPolicy
}

func (srv *server) prepareAI(c warRoomAICapture) (aiSubmission, error) {
	req, err := srv.externalEvidence(c)
	if err != nil {
		return aiSubmission{}, err
	}
	if req.IncidentInvestigation != srv.incidentEvidenceEnabled {
		return aiSubmission{}, errDisclosure
	}
	disclosure, err := aianalysis.PreviewRequest(srv.aiProvider, req)
	if err != nil || disclosure.Body == "" {
		return aiSubmission{}, errDisclosure
	}
	return aiSubmission{req, disclosure, srv.disclosurePolicy()}, nil
}

func (srv *server) currentSubmission(s aiSubmission) bool {
	if s.policy != srv.disclosurePolicy() || !srv.permitsAIRequest(s.request) || s.request.IncidentInvestigation != srv.incidentEvidenceEnabled {
		return false
	}
	current, err := aianalysis.PreviewRequest(srv.aiProvider, s.request)
	return err == nil && current == s.disclosure
}

// The handlers supply approval only from a successfully redeemed server
// preview, never from a client-supplied flag or evidence string.
func (srv *server) analyzeWithPolicy(ctx context.Context, s aiSubmission, approval *aianalysis.RequestPreview) (*aianalysis.AnalysisResponse, error) {
	if !srv.currentSubmission(s) || approval != nil && *approval != s.disclosure {
		return nil, errDisclosure
	}
	for _, item := range s.request.Evidence {
		if (item.Type == aianalysis.EvidenceLogExcerpt || item.Type == aianalysis.EvidenceLogSignals) && approval == nil {
			return nil, errDisclosure
		}
	}
	return srv.aiProvider.Analyze(ctx, s.request)
}

// Compare exact counts and observation times. A scan advances the displayed
// age of an unchanged warning, but the approved body keeps its captured age.
func samePublishedEvidence(a, b aianalysis.AnalysisRequest) bool {
	return a.FirstDetected.Equal(b.FirstDetected) && a.ReopenCount == b.ReopenCount &&
		a.ResourceKind == b.ResourceKind && a.ResourceName == b.ResourceName && a.Namespace == b.Namespace &&
		a.IssueType == b.IssueType && a.Severity == b.Severity && a.Cluster == b.Cluster &&
		slices.EqualFunc(a.Evidence, b.Evidence, sameObservation)
}

var warningAge = regexp.MustCompile(`; age_seconds=[0-9]+$`)

func sameObservation(a, b aianalysis.EvidenceItem) bool {
	if a.Type == aianalysis.EvidenceEvent && a.Summary == "Warning Event observation" && !a.EventObservedAt.IsZero() {
		a.Details = warningAge.ReplaceAllString(a.Details, "; age_seconds=captured")
		b.Details = warningAge.ReplaceAllString(b.Details, "; age_seconds=captured")
	}
	return a == b
}

func incidentCapture(c warRoomAICapture, items []aianalysis.EvidenceItem) (warRoomAICapture, error) {
	c.Request.IncidentInvestigation = true
	c.Request.Evidence = mergeIncidentEvidence(c.Request.Evidence, items)
	stable := c.Request
	stable.Evidence = mergeIncidentEvidence(c.StableEvidence, items)
	encoded, err := validateAndEncodeWarRoomAIRequest(stable)
	if err != nil {
		return c, err
	}
	digest := sha256.Sum256(encoded)
	c.Hash = hex.EncodeToString(digest[:])
	return c, nil
}
