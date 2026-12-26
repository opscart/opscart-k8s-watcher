package main

import (
	"fmt"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Wording of a conclusion the engine states with a certainty: what is
// concluded, and for a probable one the sentence that says what would confirm it.

// probeLoopTitle names the probe response that keeps a container restarting:
// "liveness probe HTTP 404 at /healthz causes the restarts".
func (ix intelIndex) probeLoopTitle(f investigation.Finding) string {
	title := "probe failure"
	if o, ok := ix.cited(f, investigation.CodeLivenessFailed, investigation.CodeStartupFailed); ok {
		title = probeKindWord(o.Code) + probeResponse(o)
	} else if o, ok := ix.cited(f, investigation.CodeProbeRequestLogged); ok {
		title = o.Detail.Probe.Kind + " probe" + probeResponse(o)
	}
	if o, ok := ix.cited(f, investigation.CodeProbeConfigured); ok && o.Detail.Path != "" {
		title += " at " + o.Detail.Path
	}
	return title + " causes the restarts"
}

func probeResponse(o investigation.Observation) string {
	switch {
	case o.Status > 0:
		return fmt.Sprintf(" HTTP %d", o.Status)
	case o.Detail.Reason == investigation.ProbeTimeout:
		return " timeout"
	case o.Detail.Reason == investigation.ProbeRefused:
		return " connection refused"
	}
	return " failure"
}

// certaintyNote says in one sentence why a conclusion is only probable.
func (ix intelIndex) certaintyNote(f investigation.Finding) string {
	if f.Certainty != investigation.CertaintyProbable {
		return ""
	}
	for _, g := range f.Limits {
		switch g.Code {
		case investigation.GapRestartEventMissing:
			return "Probable, not confirmed: no Killing event is retained for the latest run, because Kubernetes limits how often it updates repeated events."
		case investigation.GapEnvironmentSource:
			return "Probable, not confirmed: OpsCart does not read every source of the container's environment."
		}
	}
	return "Probable, not confirmed: the application's message is the only sign that the name is an environment variable."
}
