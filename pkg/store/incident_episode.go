package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// IncidentEpisode identifies the current open period of one active incident:
// its record's first detection and its genuine reopen count. first_seen never
// changes for a record, and each genuine reopen adds one REOPENED event while
// an absorbed flap adds none, so together they name one episode for as long
// as the record's journal is complete.
type IncidentEpisode struct {
	FirstSeen time.Time
	Reopens   int
}

// EpisodeReader is an optional, read-only capability. A Store without it,
// such as NullStore, has no verifiable episode history: callers must treat
// that as unverifiable, never as a new or unchanged episode.
type EpisodeReader interface {
	ActiveEpisode(cluster, fingerprint string) (IncidentEpisode, error)
}

var _ EpisodeReader = (*SQLiteStore)(nil)

var (
	// ErrNoActiveEpisode: no active record for the fingerprint in the cluster.
	ErrNoActiveEpisode = errors.New("store: no active incident episode")
	// ErrEpisodeAmbiguous: more than one record could be the episode.
	ErrEpisodeAmbiguous = errors.New("store: incident episode is ambiguous")
	// ErrEpisodeUnverified: the record or its journal cannot prove the episode.
	ErrEpisodeUnverified = errors.New("store: incident episode cannot be verified")
)

// episodeQuery reads every record stored under the fingerprint's aliases in
// one cluster, with the journal aggregates that prove its episode, in one
// statement and so from one consistent read. The unique (cluster,
// fingerprint) index bounds the result to one row per alias, and each
// record's events are aggregated in SQL through the incident_events
// (incident_id, ...) index, so no timeline is loaded.
//
// misordered counts lifecycle events out of the writer's order. The writer
// alternates RESOLVED and REOPENED in time, starting with a resolution (an
// absorbed flap deletes its RESOLVED), so the n-th lifecycle event by
// (occurred_at, id) is a resolution exactly when n is odd.
//
// retained is the prune watermark. PruneOlderThan deletes an active
// incident's non-DETECTED events and the cluster's snapshots older than the
// same cutoff in one transaction, so a snapshot that is still stored at or
// before first_seen proves that every cutoff ever applied was no later than
// first_seen, and therefore that no event of this record was pruned. The
// retained DETECTED event proves nothing here: pruning keeps it at any age.
const episodeQuery = `WITH candidates AS (
	SELECT id FROM incidents WHERE cluster = ? AND fingerprint IN (%s)
), lifecycle AS (
	SELECT incident_id, event_type,
		ROW_NUMBER() OVER (PARTITION BY incident_id ORDER BY occurred_at, id) AS n
	FROM incident_events
	WHERE incident_id IN (SELECT id FROM candidates) AND event_type IN ('RESOLVED', 'REOPENED')
)
SELECT i.id, i.status, i.first_seen, i.last_seen,
	COALESCE(SUM(e.event_type = 'DETECTED'), 0),
	MIN(CASE WHEN e.event_type = 'DETECTED' THEN e.occurred_at END),
	COALESCE(SUM(e.event_type = 'REOPENED'), 0),
	COALESCE(SUM(e.event_type = 'RESOLVED'), 0),
	MIN(e.occurred_at),
	(SELECT COUNT(*) FROM lifecycle l
		WHERE l.incident_id = i.id AND ((l.n & 1) = 1) != (l.event_type = 'RESOLVED')),
	EXISTS (SELECT 1 FROM cluster_snapshots s
		WHERE s.cluster = i.cluster AND s.scanned_at <= i.first_seen)
FROM incidents i LEFT JOIN incident_events e ON e.incident_id = i.id
WHERE i.id IN (SELECT id FROM candidates)
GROUP BY i.id
ORDER BY i.id`

type episodeRecord struct {
	id                  int64
	status              string
	firstSeen, lastSeen int64
	detections          int
	detectedAt          sql.NullInt64
	reopens, resolves   int
	earliest            sql.NullInt64
	misordered          int
	retained            bool
}

// ActiveEpisode returns the episode of the single active record stored under
// fingerprint, or any of its legacy issue-type aliases, in exactly this
// cluster key. It never falls back to another cluster and never picks one
// of several candidates: two active alias records, or a resolved alias that
// shares the active record's first detection, are ambiguous.
func (s *SQLiteStore) ActiveEpisode(cluster, fingerprint string) (IncidentEpisode, error) {
	if s == nil || s.db == nil {
		return IncidentEpisode{}, errors.New("store: unavailable")
	}
	if !validEpisodeFingerprint(fingerprint) {
		return IncidentEpisode{}, ErrEpisodeUnverified
	}
	aliases := fingerprintAliases(fingerprint)
	args := make([]any, 0, len(aliases)+1)
	args = append(args, cluster)
	for _, alias := range aliases {
		args = append(args, alias)
	}
	rows, err := s.db.Query(fmt.Sprintf(episodeQuery, placeholders(len(aliases))), args...)
	if err != nil {
		return IncidentEpisode{}, err
	}
	defer rows.Close()
	var records []episodeRecord
	for rows.Next() {
		var r episodeRecord
		if err := rows.Scan(&r.id, &r.status, &r.firstSeen, &r.lastSeen, &r.detections,
			&r.detectedAt, &r.reopens, &r.resolves, &r.earliest, &r.misordered, &r.retained); err != nil {
			return IncidentEpisode{}, err
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return IncidentEpisode{}, err
	}
	return activeEpisode(records)
}

func activeEpisode(records []episodeRecord) (IncidentEpisode, error) {
	var active []episodeRecord
	for _, r := range records {
		if r.status == "active" {
			active = append(active, r)
		}
	}
	switch len(active) {
	case 0:
		return IncidentEpisode{}, ErrNoActiveEpisode
	case 1:
	default:
		return IncidentEpisode{}, ErrEpisodeAmbiguous
	}
	a := active[0]
	for _, r := range records {
		if r.id != a.id && r.firstSeen == a.firstSeen {
			return IncidentEpisode{}, ErrEpisodeAmbiguous
		}
	}
	if !a.verified() {
		return IncidentEpisode{}, ErrEpisodeUnverified
	}
	return IncidentEpisode{FirstSeen: time.Unix(a.firstSeen, 0), Reopens: a.reopens}, nil
}

// verified reports whether the record and its journal are exactly what the
// writer produces for an active incident whose history was never pruned:
// one DETECTED event written with first_seen, no event before it, and
// resolutions and genuine reopens alternating in time, as many of each, so
// the last is a reopen. A record from before the journal existed has no
// DETECTED event.
func (r episodeRecord) verified() bool {
	return r.firstSeen > 0 && r.lastSeen >= r.firstSeen &&
		r.detections == 1 && r.detectedAt.Valid && r.detectedAt.Int64 == r.firstSeen &&
		r.earliest.Valid && r.earliest.Int64 == r.firstSeen &&
		r.reopens >= 0 && r.resolves == r.reopens && r.misordered == 0 && r.retained
}

// validEpisodeFingerprint accepts the stored identity shape
// "scope/Kind/name.../issue_type" with no empty segment.
func validEpisodeFingerprint(fingerprint string) bool {
	parts := strings.Split(fingerprint, "/")
	if len(parts) < 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	return true
}
