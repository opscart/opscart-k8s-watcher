package store

import (
	"fmt"
	"time"
)

// groupOrder maps a grouped sort key to a trusted ORDER BY expression over
// the aggregate columns of QueryIncidentGroups. Desc selects the "most"
// direction: most severe, most recent, most incidents, or Z→A for names.
// Cluster and key break ties so pagination is deterministic.
func groupOrder(sort string, desc bool) string {
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	inverse := "DESC"
	if desc {
		inverse = "ASC"
	}
	var primary string
	switch sort {
	case "severity":
		primary = "rank " + inverse + ", last_seen DESC"
	case "last_seen":
		primary = "last_seen " + dir
	case "count":
		primary = "cnt " + dir + ", rank ASC"
	case "name":
		primary = "name_key " + dir + ", name " + dir
	case "cluster":
		primary = "cluster " + dir + ", rank ASC"
	default: // priority: groups with open findings first, then severity, then recency
		primary = "(open_cnt > 0) DESC, rank ASC, last_seen DESC"
	}
	return primary + ", cluster ASC, scope ASC, gkey ASC"
}

// QueryIncidentGroups groups the filtered records by cluster, resource scope
// and stored identity before paginating, then loads the page's member records with
// one batched query. Classification is excluded from the grouping key, so
// one workload with several findings is one group, while identical names
// in different clusters or namespaces stay separate.
func (s *SQLiteStore) QueryIncidentGroups(q RegistryQuery) ([]IncidentGroup, int, error) {
	src, args := q.source()
	var total int
	if err := s.db.QueryRow(
		"SELECT COUNT(*) FROM (SELECT 1 FROM ("+src+") GROUP BY cluster, scope, gkey)", args...,
	).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 {
		return nil, 0, nil
	}
	size, offset := q.page(25)
	groups, err := s.groupPage(src, args, groupOrder(q.Sort, q.Desc), size, offset)
	if err != nil {
		return nil, 0, err
	}
	if err := s.attachMembers(src, args, groups); err != nil {
		return nil, 0, err
	}
	return groups, total, nil
}

func (s *SQLiteStore) groupPage(src string, args []any, order string, size, offset int) ([]IncidentGroup, error) {
	rows, err := s.db.Query(fmt.Sprintf(`
		SELECT cluster, gkey, scope, MIN(namespace), COUNT(*) AS cnt,
			SUM(status = 'active') AS open_cnt, SUM(reopens > 0),
			COALESCE(MIN(CASE WHEN status = 'active' THEN sev_rank END), MIN(sev_rank)) AS rank,
			MAX(last_seen) AS last_seen, MIN(dname) AS name, lower(MIN(dname)) AS name_key
		FROM (%s) GROUP BY cluster, scope, gkey ORDER BY %s LIMIT ? OFFSET ?`, src, order),
		append(append([]any{}, args...), size, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []IncidentGroup
	for rows.Next() {
		var g IncidentGroup
		var rank int
		var last int64
		var name, nameKey string
		if err := rows.Scan(&g.Cluster, &g.Key, &g.Scope, &g.Namespace, &g.Count, &g.Open,
			&g.Recurring, &rank, &last, &name, &nameKey); err != nil {
			return nil, err
		}
		g.Severity, g.LastSeen = severityForRank(rank), time.Unix(last, 0)
		g.Kind, g.Name = SplitGroupKey(g.Key)
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

// attachMembers loads every matching record of the given groups in one
// query (never per row) and assigns them in priority order.
func (s *SQLiteStore) attachMembers(src string, args []any, groups []IncidentGroup) error {
	if len(groups) == 0 {
		return nil
	}
	index := make(map[string]int, len(groups))
	memberArgs := append([]any{}, args...)
	for i, g := range groups {
		key := groupIdentity(g.Cluster, g.Scope, g.Key)
		index[key] = i
		memberArgs = append(memberArgs, key)
	}
	rows, err := s.db.Query(fmt.Sprintf(`
		SELECT %s FROM (%s) WHERE `+groupIdentitySQL+` IN (%s)
		ORDER BY (status = 'active') DESC, sev_rank ASC, last_seen DESC, fingerprint ASC`,
		selectColumns, src, placeholders(len(groups))), memberArgs...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		inc, _, err := scanRegistryIncident(rows)
		if err != nil {
			return err
		}
		if i, ok := index[groupIdentity(inc.Cluster, inc.Scope, inc.GroupKey)]; ok {
			groups[i].Incidents = append(groups[i].Incidents, inc)
		}
	}
	return rows.Err()
}
