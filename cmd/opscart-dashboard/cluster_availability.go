package main

import (
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// Cluster availability describes whether OpsCart can currently observe a
// cluster. It is deliberately separate from incident severity (Critical /
// Warning / Healthy): severity is only meaningful for a cluster that is
// Reporting, and a cluster that is not reporting must never read as healthy
// or show zero findings.
const (
	availConnecting  = "Connecting"
	availReporting   = "Reporting"
	availStale       = "Stale"
	availUnavailable = "Unavailable"
)

// staleAfter is how old a cluster's last successful analysis may be before
// its data is presented as stale.
const staleAfter = 3 * dashboardScanInterval

// failureClientConfig marks a client that could not be constructed from its
// configuration, as opposed to one the API server later rejected.
const failureClientConfig acquisition.Failure = "client-configuration"

type clusterAvailability struct {
	State string
	// Reason is a sanitized diagnostic category, never a raw error.
	Reason string
	// LastScan is the last successful analysis; zero if there never was one.
	LastScan time.Time
}

// failureLabel turns a failure category into display text. Anything it does
// not recognize reads as incomplete synchronization rather than exposing
// detail.
func failureLabel(f acquisition.Failure) string {
	switch f {
	case acquisition.FailureNone:
		return ""
	case acquisition.FailureCredential:
		return "Credential unavailable"
	case acquisition.FailureAuthentication:
		return "Authentication failed"
	case acquisition.FailurePermission:
		return "Permission denied"
	case acquisition.FailureUnreachable:
		return "Cluster unreachable"
	case failureClientConfig:
		return "Client configuration error"
	default:
		return "Synchronization incomplete"
	}
}

// classifyClientError categorizes a failure to construct a cluster client.
// Credential problems keep their own category; every other construction
// failure is a configuration problem.
func classifyClientError(err error) acquisition.Failure {
	if f := acquisition.ClassifyFailure(err); f == acquisition.FailureCredential {
		return f
	}
	return failureClientConfig
}

// availability derives the cluster's current availability from state OpsCart
// already holds; it performs no Kubernetes calls.
func (s *dashboardState) availability(now time.Time) clusterAvailability {
	s.mu.RLock()
	scan, rt, startedAt, initFailure := s.scan, s.acquisition, s.startedAt, s.initFailure
	at := s.observation.CompletedAt
	s.mu.RUnlock()
	if scan != nil && at.IsZero() && scan.report != nil {
		at = scan.report.Timestamp
	}

	failure := initFailure
	var latest *clusterstate.ClusterSnapshot
	if rt != nil {
		if f := rt.Failure(); f != acquisition.FailureNone {
			failure = f
		}
		latest = rt.ClusterState().Latest()
	}

	if scan != nil {
		if at.IsZero() || now.Sub(at) > staleAfter || failure != acquisition.FailureNone {
			return clusterAvailability{State: availStale, Reason: failureLabel(failure), LastScan: at}
		}
		if latest != nil && !analyzedSinceTrusted(latest, at) {
			return clusterAvailability{State: availStale, Reason: failureLabel(acquisition.FailureUnknown), LastScan: at}
		}
		return clusterAvailability{State: availReporting, LastScan: at}
	}
	switch {
	case failure != acquisition.FailureNone:
		return clusterAvailability{State: availUnavailable, Reason: failureLabel(failure)}
	case rt != nil && !startedAt.IsZero() && now.Sub(startedAt) > acquisitionSyncTimeout:
		return clusterAvailability{State: availUnavailable, Reason: failureLabel(acquisition.FailureUnknown)}
	default:
		return clusterAvailability{State: availConnecting}
	}
}

// analyzedSinceTrusted reports whether the scan completed at at reflects the
// cluster's current trustworthy acquisition. A scan finished before
// acquisition last became trustworthy predates a recovery: it stays last
// known until an analysis of the recovered state completes.
func analyzedSinceTrusted(latest *clusterstate.ClusterSnapshot, at time.Time) bool {
	return latest.Trustworthy() && !at.Before(latest.AcquisitionSince())
}

// setRuntime publishes a successfully constructed runtime and its
// coordinator. Handlers read these fields concurrently with a retrying
// initialization, so every access goes through mu.
func (s *dashboardState) setRuntime(rt *acquisition.Runtime, coordinator *clusterstate.Coordinator) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acquisition = rt
	s.coordinator = coordinator
	s.initFailure = acquisition.FailureNone
}

func (s *dashboardState) acquisitionRuntime() *acquisition.Runtime {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.acquisition
}

// recordInitFailure remembers why the client could not be built; the first
// attempt time anchors the "synchronization incomplete" grace period.
func (s *dashboardState) recordInitFailure(f acquisition.Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initFailure = f
}

func (s *dashboardState) markStarted(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.startedAt.IsZero() {
		s.startedAt = now
	}
}
