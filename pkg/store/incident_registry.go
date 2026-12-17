package store

import (
	"fmt"
	"strings"
	"time"
)

// Registry status filters. "open" is every unresolved record (including
// those inside the resolution delay); "reopened" narrows that to records
// with at least one genuine REOPENED event.
const (
	RegistryStatusOpen     = "open"
	RegistryStatusReopened = "reopened"
	RegistryStatusResolved = "resolved"
	RegistryStatusAll      = "all"
)

// Registry resource scopes, derived from the stored identity: node incidents
// carry the "cluster/Node/" fingerprint prefix, namespace findings their
// namespace-scoped issue types, and everything else is workload-scoped.
const (
	ScopeWorkload  = "workload"
	ScopeNode      = "node"
	ScopeNamespace = "namespace"
)

// IncidentRegistry is the read model behind the Incidents page. It is an
// optional capability: a Store without it (e.g. NullStore) has no retained
// history, which callers must present as unavailable rather than empty.
type IncidentRegistry interface {
	QueryIncidentGroups(q RegistryQuery) ([]IncidentGroup, int, error)
	QueryRegistryIncidents(q RegistryQuery) ([]RegistryIncident, int, error)
	CountRegistry(q RegistryQuery) (RegistryCounts, error)
	RegistryFacets(clusters []string) (RegistryFacets, error)
	ExportRegistry(q RegistryQuery, emit func([]RegistryIncident) error) error
}

var _ IncidentRegistry = (*SQLiteStore)(nil)

// RegistryQuery filters retained incidents across one or more clusters.
// Clusters is required; other zero values mean "no filter".
type RegistryQuery struct {
	Clusters  []string
	Text      string
	Namespace string
	IssueType string
	Severity  string
	Status    string // RegistryStatus*; empty means all
	Recurring bool   // at least one genuine REOPENED event
	Scope     string // Scope*; empty means all
	Sort      string
	Desc      bool
	Page      int
	PerPage   int
}

// RegistryIncident is one retained incident record.
type RegistryIncident struct {
	Cluster      string
	Fingerprint  string
	GroupKey     string // the stored identity without its classification segment
	Scope        string
	Namespace    string
	Resource     string // last recorded focus resource (pod, node or "namespace")
	IssueType    string
	Severity     string
	Status       string // active | resolved
	ReopenCount  int
	FirstSeen    time.Time
	LastSeen     time.Time
	RestartCount int
	Trend        string // set only by QueryRegistryIncidents, and only when derivable
}

// IncidentGroup is one stored identity (workload, node or namespace) and its
// matching incident records, one per classification.
type IncidentGroup struct {
	Cluster   string
	Key       string
	Scope     string
	Namespace string
	Kind      string // identity kind segment, e.g. "Workload" or "Node"
	Name      string // identity name segment, e.g. owner name or node name
	Count     int
	Open      int
	Recurring int
	Severity  string // highest open severity, or highest overall when none is open
	LastSeen  time.Time
	Incidents []RegistryIncident
}

// RegistryCounts holds the summary strip. The first four ignore status,
// severity and recurrence filters so the clickable metrics stay stable;
// the rest describe exactly the filtered result.
type RegistryCounts struct {
	Open, CriticalOpen, HighOpen, Resolved int
	Matching, Workloads, Resources         int
	Recurring                              int
}

// RegistryFacets are the distinct filter values present in retained history.
type RegistryFacets struct {
	Namespaces []string
	IssueTypes []string
}

// registryColumns derives grouping key, scope, severity rank and genuine
// reopen count per record. The grouping key strips the final path segment
// (the classification) using rtrim with the fingerprint's own non-slash
// characters, which SQLite can evaluate without a custom function. Reopens
// use a correlated count on the incident_events(incident_id, ...) index.
const registryColumns = `i.id, i.cluster, i.fingerprint, i.namespace, i.resource, i.issue_type,
	i.severity, i.status, i.first_seen, i.last_seen, i.current_restart_count,
	rtrim(i.fingerprint, replace(i.fingerprint, '/', '')) AS gkey,
	CASE WHEN substr(i.fingerprint, 1, 13) = 'cluster/Node/' THEN 'node'
		WHEN i.issue_type IN ('unprotected_namespace', 'idle_namespace') THEN 'namespace'
		ELSE 'workload' END AS scope,
	CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
		WHEN 'low' THEN 3 ELSE 4 END AS sev_rank,
	(SELECT COUNT(*) FROM incident_events e
		WHERE e.incident_id = i.id AND e.event_type = 'REOPENED') AS reopens`

// displayNameSQL is the name a group is shown under: the namespace for
// namespace findings (whose stored owner segment is the literal
// "namespace"), otherwise the identity's name segment after "ns/Kind/".
const displayNameSQL = `CASE WHEN scope = 'namespace' THEN namespace ELSE rtrim(substr(
	substr(gkey, instr(gkey, '/') + 1),
	instr(substr(gkey, instr(gkey, '/') + 1), '/') + 1), '/') END`

// groupIdentitySQL identifies a group: cluster, resource scope and stored
// identity without classification. Scope is part of it because a workload
// named "namespace" and a namespace finding share the same stored prefix.
const groupIdentitySQL = "cluster || char(31) || scope || char(31) || gkey"

func groupIdentity(cluster, scope, key string) string {
	return cluster + "\x1f" + scope + "\x1f" + key
}

// selectColumns lists the derived source columns read into RegistryIncident.
const selectColumns = `id, cluster, fingerprint, namespace, resource, issue_type, severity,
	status, first_seen, last_seen, current_restart_count, gkey, scope, reopens`

// source returns a subquery over the filtered records with derived columns.
func (q RegistryQuery) source() (string, []any) {
	inner := []string{"i.cluster IN (" + placeholders(len(q.Clusters)) + ")"}
	args := make([]any, 0, len(q.Clusters)+8)
	for _, c := range q.Clusters {
		args = append(args, c)
	}
	if text := strings.TrimSpace(q.Text); text != "" {
		like := "%" + escapeLike(text) + "%"
		aliases := issueTypeAliases(text)
		inner = append(inner, `(i.resource LIKE ? ESCAPE '\' OR i.namespace LIKE ? ESCAPE '\'
			OR i.fingerprint LIKE ? ESCAPE '\' OR i.issue_type LIKE ? ESCAPE '\'
			OR i.issue_type IN (`+placeholders(len(aliases))+"))")
		args = append(args, like, like, like, like)
		for _, a := range aliases {
			args = append(args, a)
		}
	}
	if q.Namespace != "" {
		inner = append(inner, "i.namespace = ?")
		args = append(args, q.Namespace)
	}
	if q.IssueType != "" {
		aliases := issueTypeAliases(q.IssueType)
		inner = append(inner, "i.issue_type IN ("+placeholders(len(aliases))+")")
		for _, a := range aliases {
			args = append(args, a)
		}
	}
	if q.Severity != "" {
		inner = append(inner, "i.severity = ?")
		args = append(args, q.Severity)
	}

	outer := []string{"1"}
	if q.Scope != "" {
		outer = append(outer, "scope = ?")
		args = append(args, q.Scope)
	}
	switch q.Status {
	case RegistryStatusOpen:
		outer = append(outer, "status = 'active'")
	case RegistryStatusReopened:
		outer = append(outer, "status = 'active' AND reopens > 0")
	case RegistryStatusResolved:
		outer = append(outer, "status = 'resolved'")
	}
	if q.Recurring {
		outer = append(outer, "reopens > 0")
	}
	return fmt.Sprintf("SELECT *, %s AS dname FROM (SELECT %s FROM incidents i WHERE %s) WHERE %s",
		displayNameSQL, registryColumns, strings.Join(inner, " AND "), strings.Join(outer, " AND ")), args
}

// page returns the bounded page size and offset.
func (q RegistryQuery) page(defaultSize int) (int, int) {
	size := q.PerPage
	if size <= 0 {
		size = defaultSize
	}
	size = min(size, 200)
	page := max(q.Page, 1)
	return size, (page - 1) * size
}

func placeholders(n int) string {
	if n <= 0 {
		return "NULL"
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

type rowScanner interface{ Scan(dest ...any) error }

// rowKey is a record's database identity, kept out of RegistryIncident so
// it never reaches presentation: id for batched follow-up queries and the
// stored (un-normalized) fingerprint for keyset pagination.
type rowKey struct {
	id          int64
	fingerprint string
}

// scanRegistryIncident reads one row produced with selectColumns.
func scanRegistryIncident(rows rowScanner) (RegistryIncident, rowKey, error) {
	var inc RegistryIncident
	var key rowKey
	var first, last int64
	err := rows.Scan(&key.id, &inc.Cluster, &key.fingerprint, &inc.Namespace, &inc.Resource,
		&inc.IssueType, &inc.Severity, &inc.Status, &first, &last, &inc.RestartCount,
		&inc.GroupKey, &inc.Scope, &inc.ReopenCount)
	if err != nil {
		return inc, key, err
	}
	inc.Fingerprint = normalizeFingerprint(key.fingerprint)
	inc.IssueType = CanonicalIssueType(inc.IssueType)
	inc.FirstSeen, inc.LastSeen = time.Unix(first, 0), time.Unix(last, 0)
	return inc, key, nil
}

// SplitGroupKey returns the kind and name segments of a grouping key such
// as "payments/Workload/api/" or "cluster/Node/worker-1/".
func SplitGroupKey(key string) (kind, name string) {
	parts := strings.Split(strings.TrimSuffix(key, "/"), "/")
	if len(parts) < 3 {
		return "", strings.TrimSuffix(key, "/")
	}
	return parts[1], strings.Join(parts[2:], "/")
}

func severityForRank(rank int) string {
	switch rank {
	case 0:
		return "critical"
	case 1:
		return "high"
	case 2:
		return "medium"
	case 3:
		return "low"
	}
	return "unknown"
}
