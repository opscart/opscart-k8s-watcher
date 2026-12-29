package aianalysis

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// RequestPreview includes the exact JSON body, never HTTP credentials.
// The private digest detects route changes without disclosing URL paths.
type RequestPreview struct {
	Provider    string `json:"provider"`
	Destination string `json:"destination"`
	Model       string `json:"model"`
	Summary     string `json:"summary"`
	Body        string `json:"body"`
	endpoint    [32]byte
}

// PreviewRequest is entirely local. Unsupported providers cannot silently
// substitute a generic approximation for their actual wire format.
func PreviewRequest(provider AIProvider, req AnalysisRequest) (RequestPreview, error) {
	p, ok := provider.(interface {
		Preview(AnalysisRequest) (RequestPreview, error)
	})
	if !ok {
		return RequestPreview{}, errors.New("provider preview unavailable")
	}
	return p.Preview(req)
}

// DestinationKey binds in-memory results to the configured provider route.
func (p *openAIProvider) DestinationKey() [32]byte {
	return sha256.Sum256([]byte(p.providerName + "\x00" + p.endpoint + "\x00" + p.model + "\x00" + p.authMode))
}

func (p *openAIProvider) Preview(req AnalysisRequest) (RequestPreview, error) {
	body, err := p.requestBody(req)
	if err != nil {
		return RequestPreview{}, err
	}
	dest, err := url.Parse(p.endpoint)
	if err != nil || dest.Hostname() == "" {
		return RequestPreview{}, errors.New("invalid destination")
	}
	origin := dest.Scheme + "://" + dest.Host
	summary := fmt.Sprintf("Provider %s · %s · Model %s\nCluster %s · Namespace %s · %s/%s\n"+
		"%s · %s · First detected %s · Reopens %d", p.providerName, origin, p.model,
		req.Cluster, req.Namespace, req.ResourceKind, req.ResourceName, req.IssueType, req.Severity,
		req.FirstDetected.Format(time.RFC3339Nano), req.ReopenCount)
	if dest.Scheme == "http" {
		summary = "Warning — unencrypted loopback HTTP for local testing only.\n" + summary
	}
	return RequestPreview{Provider: p.providerName, Destination: origin, Model: p.model,
		Summary: summary, Body: string(body), endpoint: p.DestinationKey()}, nil
}
