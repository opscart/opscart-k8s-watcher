package store

import "time"

// FleetHistory returns the peak snapshot finding count in each hour of the
// rolling window. Nil buckets mean no recorded observations.
func (s *SQLiteStore) FleetHistory(cluster string, end time.Time) ([24]*int, error) {
	var hours [24]*int
	start := end.Add(-24 * time.Hour).Unix()
	rows, err := s.db.Query(`SELECT (scanned_at - ?) / 3600, MAX(critical_count + warning_count)
		FROM cluster_snapshots WHERE cluster = ? AND scanned_at >= ? AND scanned_at < ?
		GROUP BY 1`, start, cluster, start, end.Unix())
	if err != nil {
		return hours, err
	}
	defer rows.Close()
	for rows.Next() {
		var bucket, count int
		if err := rows.Scan(&bucket, &count); err != nil {
			return hours, err
		}
		hours[bucket] = &count
	}
	return hours, rows.Err()
}
