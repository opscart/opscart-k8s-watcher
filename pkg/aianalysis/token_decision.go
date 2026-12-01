package aianalysis

import (
	"fmt"
	"strings"
)

// Must match the operation label that the dashboard's log-signal classifier and
// excerpt sanitizer use for token acquisition (acquire_token).
const (
	tokenOperationLabel = "acquire_token"
	clientSecretExpired = "detail=invalid_client: client secret expired"
	targetConfigSummary = "Target container configuration"
)

// tokenFailure is an application-reported HTTP 401 from token acquisition.
type tokenFailure struct {
	evidenceID, configID       int
	container, run, dependency string
	init, expiryReported       bool
}

// observedTokenFailure returns the most recent token acquisition 401 in the
// log excerpts. Other 401s are ordinary application requests and are ignored.
func observedTokenFailure(evidence []EvidenceItem) (tokenFailure, bool) {
	var found tokenFailure
	ok := false
	for i, item := range evidence {
		if item.Type != EvidenceLogExcerpt {
			continue
		}
		header, body, _ := strings.Cut(item.Details, "\n")
		identity := detailFields(header)
		for _, line := range strings.Split(body, "\n") {
			fields := map[string]string{}
			for _, part := range strings.Fields(line) {
				if key, value, cut := strings.Cut(part, "="); cut {
					fields[key] = value
				}
			}
			if fields["operation"] != tokenOperationLabel || fields["status"] != "401" {
				continue
			}
			found = tokenFailure{evidenceID: i + 1, container: identity["container"], run: identity["run"],
				dependency: fields["dependency"], expiryReported: strings.Contains(line, clientSecretExpired)}
			ok = true
		}
	}
	if ok {
		for i, item := range evidence {
			config := detailFields(item.Details)
			if item.Summary == targetConfigSummary && found.container != "" && config["container"] == found.container {
				found.configID, found.init = i+1, config["role"] == "init"
			}
		}
	}
	return found, ok
}

// reviewTokenDecision replaces the model's decision for a failed token request.
// The excerpt establishes the operation, dependency, status and, only when it
// says so, a reported expiry. It never establishes why a request was rejected,
// which token or credential is wrong, who owns it, or that rotation is needed.
func reviewTokenDecision(req AnalysisRequest, d *incidentDecision) {
	f, ok := observedTokenFailure(req.Evidence)
	if !ok {
		return
	}
	d.ActionKind = "next_check"
	d.FindingSources = []int{f.evidenceID}
	if f.init {
		d.FindingSources = append(d.FindingSources, f.configID)
	}
	d.ActionSources = []int{f.evidenceID}
	target := f.dependency
	if target == "" {
		target = "its identity provider"
	}
	subject := "Container " + f.container
	if f.container == "" {
		subject = "A container"
	}
	if f.init {
		subject = "Init container " + f.container
	}
	if f.run != "" {
		subject += " (" + f.run + " run)"
	}
	d.Finding = fmt.Sprintf("%s failed %s against %s with HTTP 401, and ", subject, tokenOperationLabel, target)
	if f.expiryReported {
		d.Finding += "the application reported that the client secret expired."
		d.Action = fmt.Sprintf("Identify the credential the workload actually uses for %s and confirm its expiry or deployed version; rotate it only if that confirms expiry.", target)
	} else {
		d.Finding += "the rejection reason is unknown."
		d.Action = fmt.Sprintf("Check the identity provider's diagnostic for this failed %s request to %s to identify the rejection reason.", tokenOperationLabel, target)
	}
	if f.init {
		d.Verify = fmt.Sprintf("Token acquisition from %s succeeds, init container %s exits 0, and the app starts.", target, f.container)
	} else {
		d.Verify = fmt.Sprintf("Token acquisition from %s succeeds and the pod becomes Ready.", target)
	}
}
