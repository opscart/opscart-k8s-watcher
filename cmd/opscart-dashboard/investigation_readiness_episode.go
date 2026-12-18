package main

import (
	"errors"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// readinessEpisodes is the readiness executor's trusted episode source: the
// incident store, read at the moment of each check.
//
// The cluster key is the raw dashboard context, exactly the key the incident
// writer persists under (persistAnalysis passes dashboardState.ctx). A
// context that is not configured is rejected before the store is read, so a
// removed context's retained history cannot answer and no other cluster is
// ever consulted.
//
// The unnamed context "" is always refused as cluster_identity_ambiguous.
// It means whatever cluster kubeconfig's current context, or the in-cluster
// service account, resolved to when each record was written, and the store
// records nothing about which physical cluster that was: a record written
// against one cluster is continued against another after a context switch
// and restart, or by opscart-scan, which writes the same key. Its history
// cannot be proven to belong to the cluster being investigated. Dashboard
// views of "" history are unaffected. A named context is trusted as the
// operator's declaration of one cluster.
//
// It returns nil, so the executor stops as episode_unavailable before any
// read, when persistence is disabled or the store cannot verify episodes
// (NullStore and any store without store.EpisodeReader). Each lookup maps
// store outcomes to fixed episode stops and drops the error itself: it can
// carry SQL and identifiers that must never reach presentation.
func readinessEpisodes(db store.Store, persistent bool, configured func(string) bool,
	clock func() time.Time) func(context, fingerprint string) (investigation.Episode, readinessStop) {
	reader, ok := db.(store.EpisodeReader)
	if !ok || !persistent || configured == nil || clock == nil {
		return nil
	}
	return func(raw, fingerprint string) (investigation.Episode, readinessStop) {
		switch {
		case !configured(raw):
			return investigation.Episode{}, stopForeignCluster
		case raw == "":
			return investigation.Episode{}, stopClusterAmbiguous
		}
		e, err := reader.ActiveEpisode(raw, fingerprint)
		switch {
		case errors.Is(err, store.ErrNoActiveEpisode):
			return investigation.Episode{}, stopEpisodeUnavailable
		case errors.Is(err, store.ErrEpisodeAmbiguous):
			return investigation.Episode{}, stopEpisodeAmbiguous
		case errors.Is(err, store.ErrEpisodeUnverified):
			return investigation.Episode{}, stopEpisodeIncomplete
		case err != nil:
			return investigation.Episode{}, stopEpisodeLookup
		case e.FirstSeen.IsZero() || e.FirstSeen.After(clock()) || e.Reopens < 0:
			return investigation.Episode{}, stopEpisodeIncomplete
		}
		return investigation.Episode{FirstSeen: e.FirstSeen, Reopens: e.Reopens}, ""
	}
}
