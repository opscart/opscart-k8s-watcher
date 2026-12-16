package store

import "time"

// Count distinct incident records. A reopened incident starts a new active
// interval. An incident that recovered and then reopened can appear in both
// the recovery and recurrence lists.
func (s *SQLiteStore) memoryWindows(cluster string, now time.Time, sb *MemoryScoreboard) error {
	rows, err := s.db.Query(`
 WITH history AS (
  SELECT i.id, i.status, i.first_seen,
         MAX(CASE WHEN e.event_type='REOPENED' THEN e.occurred_at END) AS reopened,
         MAX(CASE WHEN e.event_type='RESOLVED' THEN e.occurred_at END) AS recovered
  FROM incidents i LEFT JOIN incident_events e ON i.id=e.incident_id
      AND e.event_type IN ('REOPENED','RESOLVED')
  WHERE i.cluster=? GROUP BY i.id
 ), matches(category,id,at) AS (
  SELECT 'recurring',id,reopened FROM history WHERE reopened IS NOT NULL
  UNION ALL
  SELECT 'long',id,COALESCE(reopened,first_seen) FROM history
    WHERE status='active' AND COALESCE(reopened,first_seen) < ?
  UNION ALL
  SELECT 'recovered',id,recovered FROM history WHERE recovered BETWEEN ? AND ?
 ), ranked AS (
  SELECT category,id,COUNT(*) OVER (PARTITION BY category) AS total,
    ROW_NUMBER() OVER (PARTITION BY category ORDER BY at DESC,id DESC) AS pos
  FROM matches
 )
 SELECT r.category,r.total,i.namespace,i.resource,i.issue_type,i.fingerprint
 FROM ranked r JOIN incidents i ON i.id=r.id WHERE r.pos<=5 ORDER BY r.category,r.pos`,
		cluster, now.Add(-7*24*time.Hour).Unix(), now.Add(-24*time.Hour).Unix(), now.Unix())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var total int
		var row RecentEvent
		if err := rows.Scan(&key, &total, &row.Namespace, &row.Resource, &row.IssueType, &row.Fingerprint); err != nil {
			return err
		}
		switch key {
		case "recurring":
			sb.Reopened = total
			sb.RecurringExamples = append(sb.RecurringExamples, row)
		case "long":
			sb.ActiveOverWeek = total
			sb.LongExamples = append(sb.LongExamples, row)
		case "recovered":
			sb.RecoveredDay = total
			sb.RecoveredExamples = append(sb.RecoveredExamples, row)
		}
	}
	return rows.Err()
}
