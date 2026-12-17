package main

import "github.com/opscart/opscart-k8s-watcher/pkg/store"

// queryAllIncidentSummaries pages through QueryIncidents for callers that
// need every matching record of one cluster (War Room node correlation and
// AI evidence). The Incidents page itself uses store.IncidentRegistry.
func queryAllIncidentSummaries(db store.Store, filter store.IncidentFilter) ([]store.IncidentSummary, error) {
	filter.PerPage = 200
	filter.Page = 1
	var all []store.IncidentSummary
	for {
		items, total, err := db.QueryIncidents(filter)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if len(all) >= total || len(items) == 0 {
			return all, nil
		}
		filter.Page++
	}
}
