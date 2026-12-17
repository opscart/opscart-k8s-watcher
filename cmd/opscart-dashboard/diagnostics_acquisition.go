package main

import (
	"strings"
	"time"
)

// acquisitionDiagnostics is the Diagnostics page's Acquisition Health
// section: what the informer runtime and its connectivity verifier know about
// the cluster. It is kept apart from the scanner's API counters, which
// measure request cost, not health. Every value comes from
// acquisition.Runtime.Health, which carries failure categories only, so no
// raw error, endpoint or credential can reach the page.
type acquisitionDiagnostics struct {
	Running            bool
	State              string
	LastContact        string
	LastVerification   string
	LastVerified       string
	VerificationErrors int
	Failure            string
	Synced             int
	Degraded           int
	Kinds              int
	DegradedKinds      string
	NextCheck          string
}

func acquisitionDiagnosticsOf(state *dashboardState) acquisitionDiagnostics {
	rt := state.acquisitionRuntime()
	if rt == nil {
		return acquisitionDiagnostics{}
	}
	h := rt.Health()
	d := acquisitionDiagnostics{
		Running:            true,
		State:              "Not yet published",
		LastContact:        timeOr(h.LastContact, "No confirmed contact"),
		LastVerification:   timeOr(h.LastVerification, "Not needed yet"),
		LastVerified:       timeOr(h.LastVerified, "None yet"),
		VerificationErrors: h.VerificationErrors,
		Failure:            failureLabel(h.Failure),
		Synced:             h.Synced,
		Degraded:           len(h.Degraded),
		Kinds:              h.Kinds,
		NextCheck:          timeOr(h.NextCheck, "Not scheduled"),
	}
	if latest := rt.ClusterState().Latest(); latest != nil {
		d.State = string(latest.Acquisition())
	}
	if d.Failure == "" {
		d.Failure = "None"
	}
	names := make([]string, len(h.Degraded))
	for i, kind := range h.Degraded {
		names[i] = string(kind)
	}
	d.DegradedKinds = strings.Join(names, ", ")
	return d
}

func timeOr(t time.Time, none string) string {
	if t.IsZero() {
		return none
	}
	return t.Format(time.RFC3339)
}
