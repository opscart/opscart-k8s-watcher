package main

import "time"

// readinessDeps wires the readiness executor to state the dashboard already
// holds: its clock, each cluster's availability and published scan, the
// operator's log setting and the dashboard's own client config source. No
// route, scan or background task calls it yet.
//
// Two dependencies are deliberately absent, so the executor fails closed:
//   - authorize: the dashboard has no trusted server-side decision for an
//     investigation read, such as an operator role or a stored approval, and
//     a browser request is never one. Without it the executor only plans.
//   - episode: incident history is stored by fingerprint, and binding it to
//     a raw dashboard context, the unnamed one included, is not verified
//     here. Without it the executor stops before any read.
//
// Permission to read a log locally is never permission to send anything to
// an AI provider; nothing here reaches one.
func (srv *server) readinessDeps() readinessDeps {
	return readinessDeps{
		clock: time.Now,
		reporting: func(c string) bool {
			return srv.configuredCluster(c) && srv.getState(c).availability(time.Now()).State == availReporting
		},
		logsAllowed: func() bool { return srv.logsEnabled },
		projection: func(c string) *readinessProjection {
			if !srv.configuredCluster(c) {
				return nil
			}
			state := srv.getState(c)
			state.mu.RLock()
			scan := state.scan
			state.mu.RUnlock()
			if scan == nil {
				return nil
			}
			return scan.readiness
		},
		reader: readinessReaders(srv.kubeConfigFor, nil),
		limits: defaultReadinessLimits,
	}
}
