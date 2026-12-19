package store

import (
	"fmt"
)

// incidentOrder maps an individual-registry sort key to a trusted ORDER BY.
func incidentOrder(sort string, desc bool) string {
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	var primary string
	switch sort {
	case "severity":
		inverse := map[bool]string{true: "ASC", false: "DESC"}[desc]
		primary = "sev_rank " + inverse + ", last_seen DESC"
	case "first_seen":
		primary = "first_seen " + dir
	case "last_seen":
		primary = "last_seen " + dir
	case "restarts":
		primary = "current_restart_count " + dir
	case "reopens":
		primary = "reopens " + dir
	case "cluster":
		primary = "cluster " + dir + ", sev_rank ASC"
	default: // priority: open first, then severity, then newest
		primary = "(status = 'active') DESC, sev_rank ASC, first_seen DESC"
	}
	return primary + ", cluster ASC, fingerprint ASC"
}

// QueryRegistryIncidents lists individual records, with the restart trend
// derived only where a restart series exists (see RestartTrendApplies).
func (s *SQLiteStore) QueryRegistryIncidents(q RegistryQuery) ([]RegistryIncident, int, error) {
	src, args := q.source()
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM ("+src+")", args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 {
		return nil, 0, nil
	}
	size, offset := q.page(50)
	items, keys, err := s.registryRows(fmt.Sprintf("SELECT %s FROM (%s) ORDER BY %s LIMIT ? OFFSET ?",
		selectColumns, src, incidentOrder(q.Sort, q.Desc)), append(append([]any{}, args...), size, offset))
	if err != nil {
		return nil, 0, err
	}
	ids := make([]int64, len(keys))
	for i, k := range keys {
		ids[i] = k.id
	}
	trends, err := s.batchTrendEvents(ids)
	if err != nil {
		return nil, 0, err
	}
	for i := range items {
		if items[i].Status == "active" && RestartTrendApplies(items[i].IssueType) {
			items[i].Trend = deriveTrend(trends[ids[i]], items[i].RestartCount)
		}
	}
	return items, total, nil
}

// registryRows reads selectColumns rows and closes them before returning.
func (s *SQLiteStore) registryRows(query string, args []any) ([]RegistryIncident, []rowKey, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var items []RegistryIncident
	var keys []rowKey
	for rows.Next() {
		inc, key, err := scanRegistryIncident(rows)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, inc)
		keys = append(keys, key)
	}
	return items, keys, rows.Err()
}

// CountRegistry computes the summary strip in two aggregate queries.
func (s *SQLiteStore) CountRegistry(q RegistryQuery) (RegistryCounts, error) {
	var c RegistryCounts
	metrics := q
	metrics.Status, metrics.Severity, metrics.Recurring = "", "", false
	src, args := metrics.source()
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(status = 'active'), 0),
		COALESCE(SUM(status = 'active' AND severity = 'critical'), 0),
		COALESCE(SUM(status = 'active' AND severity = 'high'), 0),
		COALESCE(SUM(status = 'resolved'), 0) FROM (`+src+")", args...,
	).Scan(&c.Open, &c.CriticalOpen, &c.HighOpen, &c.Resolved); err != nil {
		return RegistryCounts{}, err
	}
	src, args = q.source()
	if err := s.db.QueryRow(`SELECT COUNT(*),
		COUNT(DISTINCT CASE WHEN scope = 'workload' THEN `+groupIdentitySQL+` END),
		COUNT(DISTINCT CASE WHEN scope <> 'workload' THEN `+groupIdentitySQL+` END),
		COALESCE(SUM(reopens > 0), 0) FROM (`+src+")", args...,
	).Scan(&c.Matching, &c.Workloads, &c.Resources, &c.Recurring); err != nil {
		return RegistryCounts{}, err
	}
	return c, nil
}

// RegistryFacets lists every distinct namespace and canonical issue type in
// the clusters' retained history, without a row limit.
func (s *SQLiteStore) RegistryFacets(clusters []string) (RegistryFacets, error) {
	var f RegistryFacets
	args := make([]any, len(clusters))
	for i, c := range clusters {
		args[i] = c
	}
	in := placeholders(len(clusters))
	ns, err := s.distinct("SELECT DISTINCT namespace FROM incidents WHERE cluster IN ("+in+
		") AND namespace <> '' ORDER BY namespace", args)
	if err != nil {
		return f, err
	}
	types, err := s.distinct("SELECT DISTINCT issue_type FROM incidents WHERE cluster IN ("+in+
		") ORDER BY issue_type", args)
	if err != nil {
		return f, err
	}
	seen := map[string]bool{}
	for _, t := range types {
		if c := CanonicalIssueType(t); !seen[c] {
			seen[c] = true
			f.IssueTypes = append(f.IssueTypes, c)
		}
	}
	f.Namespaces = ns
	return f, nil
}

func (s *SQLiteStore) distinct(query string, args []any) ([]string, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// exportBatch bounds memory per batch. The pool has a single connection,
// so each batch's rows are closed before emit runs: a slow client never
// holds the database while the response is written.
const exportBatch = 500

// ExportRegistry emits every matching record in (cluster, fingerprint)
// order, using keyset pagination so batches neither skip nor repeat rows.
func (s *SQLiteStore) ExportRegistry(q RegistryQuery, emit func([]RegistryIncident) error) error {
	src, args := q.source()
	var lastCluster, lastFingerprint string
	for first := true; ; first = false {
		where := "1"
		batchArgs := append([]any{}, args...)
		if !first {
			where = "(cluster > ? OR (cluster = ? AND fingerprint > ?))"
			batchArgs = append(batchArgs, lastCluster, lastCluster, lastFingerprint)
		}
		items, keys, err := s.registryRows(fmt.Sprintf(
			"SELECT %s FROM (%s) WHERE %s ORDER BY cluster ASC, fingerprint ASC LIMIT %d",
			selectColumns, src, where, exportBatch), batchArgs)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return nil
		}
		lastCluster, lastFingerprint = items[len(items)-1].Cluster, keys[len(keys)-1].fingerprint
		if err := emit(items); err != nil {
			return err
		}
		if len(items) < exportBatch {
			return nil
		}
	}
}
