package main

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	comparePath           = "/compare"
	compareNamespacesPath = "/api/compare/namespaces"
	compareCSVPath        = "/compare/export.csv"
	compareXLSXPath       = "/compare/export.xlsx"

	compareDefaultSize = 20
	compareMaxSearch   = 253
)

var compareSizes = []int{20, 50, 100, 200}

var errCompareQuery = errors.New("invalid comparison request")

// compareSelection names the two sides. Clusters are configured cluster names
// as the dashboard displays them, never a server address or a kubeconfig.
type compareSelection struct {
	RefCluster, RefNamespace string
	TgtCluster, TgtNamespace string
}

func (s compareSelection) complete() bool {
	return s.RefCluster != "" && s.RefNamespace != "" && s.TgtCluster != "" && s.TgtNamespace != ""
}

func (s compareSelection) identical() bool {
	return s.complete() && s.RefCluster == s.TgtCluster && s.RefNamespace == s.TgtNamespace
}

func (s compareSelection) swapped() compareSelection {
	return compareSelection{s.TgtCluster, s.TgtNamespace, s.RefCluster, s.RefNamespace}
}

// compareFilter narrows the rows of one result. It never changes what is
// compared.
type compareFilter struct {
	Search string // case-insensitive substring of the workload name
	Kind   string
	Status string
	Health string
	Field  string // rows with a difference in this field
	// DiffOnly keeps changed and one-sided rows.
	DiffOnly bool
}

func (f compareFilter) active() bool { return f != compareFilter{} }

type compareQuery struct {
	compareSelection
	Filter compareFilter
	Sort   string
	Page   int
	Size   int
	// Rev is the fingerprint of the result the operator is looking at.
	Rev string
	// HealthRev fingerprints the health of the rows a health filter keeps.
	// Only export links carry it.
	HealthRev string
	// Cluster is the dashboard's active cluster, kept so that comparing does
	// not change what the other pages show. It is not part of the selection.
	Cluster string
}

// cluster resolves a displayed cluster name to a configured cluster.
func (srv *server) compareCluster(name string) (string, bool) {
	for _, ctx := range srv.clusterList {
		if displayName(ctx) == name {
			return ctx, true
		}
	}
	return "", false
}

// parseCompareQuery validates every parameter. An unknown cluster or a
// malformed value is an error: nothing else is substituted for it.
func (srv *server) parseCompareQuery(values url.Values) (compareQuery, error) {
	q := compareQuery{Sort: compareSortStatus, Page: 1, Size: compareDefaultSize}
	for _, list := range values {
		if len(list) != 1 {
			return q, errCompareQuery
		}
	}
	get := values.Get
	if _, ok := srv.compareCluster(get("cluster")); ok {
		q.Cluster = get("cluster")
	}
	q.compareSelection = compareSelection{get("ref_cluster"), get("ref_ns"), get("tgt_cluster"), get("tgt_ns")}
	for _, name := range []string{q.RefCluster, q.TgtCluster} {
		if _, ok := srv.compareCluster(name); name != "" && !ok {
			return q, errors.New("unknown cluster")
		}
	}
	for _, ns := range []string{q.RefNamespace, q.TgtNamespace} {
		if ns != "" && len(validation.IsDNS1123Label(ns)) > 0 {
			return q, errors.New("invalid namespace name")
		}
	}

	q.Filter = compareFilter{
		Search: strings.TrimSpace(get("q")), Kind: get("kind"), Status: get("status"),
		Health: get("health"), Field: get("field"), DiffOnly: get("diff") == "1",
	}
	f := q.Filter
	switch {
	case len(f.Search) > compareMaxSearch || !utf8.ValidString(f.Search),
		f.Kind != "" && !slices.Contains(compare.Kinds(), compare.Kind(f.Kind)),
		f.Status != "" && !slices.Contains(compareStatuses, compareStatus(f.Status)),
		f.Health != "" && !slices.Contains(compareHealthValues, compare.HealthStatus(f.Health)),
		f.Field != "" && !knownCompareField(compare.FieldID(f.Field)),
		get("diff") != "" && get("diff") != "1":
		return q, errCompareQuery
	}

	if v := get("sort"); v != "" {
		if !slices.Contains(compareSorts, v) {
			return q, errCompareQuery
		}
		q.Sort = v
	}
	if v := get("size"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || !slices.Contains(compareSizes, n) {
			return q, errCompareQuery
		}
		q.Size = n
	}
	if v := get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return q, errCompareQuery
		}
		q.Page = n
	}
	q.Rev, q.HealthRev = get("rev"), get("hrev")
	for _, digest := range []string{q.Rev, q.HealthRev} {
		if len(digest) > 64 || strings.Trim(digest, "0123456789abcdef") != "" {
			return q, errCompareQuery
		}
	}
	return q, nil
}

func knownCompareField(id compare.FieldID) bool {
	return slices.ContainsFunc(compare.Fields(), func(r compare.FieldRule) bool { return r.ID == id })
}

// values is the query without its defaults.
func (q compareQuery) values() url.Values {
	v := url.Values{}
	set := func(key, value string) {
		if value != "" {
			v.Set(key, value)
		}
	}
	set("cluster", q.Cluster)
	set("ref_cluster", q.RefCluster)
	set("ref_ns", q.RefNamespace)
	set("tgt_cluster", q.TgtCluster)
	set("tgt_ns", q.TgtNamespace)
	set("q", q.Filter.Search)
	set("kind", q.Filter.Kind)
	set("status", q.Filter.Status)
	set("health", q.Filter.Health)
	set("field", q.Filter.Field)
	if q.Filter.DiffOnly {
		set("diff", "1")
	}
	if q.Sort != compareSortStatus {
		set("sort", q.Sort)
	}
	if q.Size != compareDefaultSize {
		set("size", strconv.Itoa(q.Size))
	}
	if q.Page > 1 {
		set("page", strconv.Itoa(q.Page))
	}
	set("rev", q.Rev)
	set("hrev", q.HealthRev)
	return v
}

func (q compareQuery) href(path string) string {
	if encoded := q.values().Encode(); encoded != "" {
		return path + "?" + encoded
	}
	return path
}
