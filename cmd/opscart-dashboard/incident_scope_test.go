package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// serveThroughMux exercises the real authenticated middleware chain.
func serveThroughMux(srv *server, target string) int {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.SetBasicAuth("reviewer", "reviewer-pass")
	rec := httptest.NewRecorder()
	srv.newMux().ServeHTTP(rec, req)
	return rec.Code
}

func scopeServer(t *testing.T, clusters ...string) *server {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "reviewer")
	t.Setenv("OPSCART_AUTH_PASS", "reviewer-pass")
	srv, db := newIncidentServer(t, clusters...)
	for _, c := range clusters {
		upsertIncidents(t, db, c, podIncident("shop", "api-0", store.IssueCrashLoop, "high"))
	}
	return srv
}

func TestIncidentScopeValidation(t *testing.T) {
	cases := []struct {
		name     string
		clusters []string
		query    string
		want     int
	}{
		{"single cluster", []string{"prod", "qa"}, "cluster=prod", http.StatusOK},
		{"all clusters", []string{"prod", "qa"}, "scope=all", http.StatusOK},
		{"default cluster", []string{"prod", "qa"}, "", http.StatusOK},
		{"scope with cluster", []string{"prod", "qa"}, "cluster=prod&scope=all", http.StatusBadRequest},
		{"scope with cluster, one configured", []string{"prod"}, "cluster=prod&scope=all", http.StatusBadRequest},
		{"unnamed context not configured", []string{"prod", "qa"}, "cluster=current-context", http.StatusBadRequest},
		{"empty cluster", []string{"prod", "qa"}, "cluster=", http.StatusBadRequest},
		{"unknown cluster", []string{"prod", "qa"}, "cluster=nope", http.StatusBadRequest},
		{"repeated cluster", []string{"prod", "qa"}, "cluster=prod&cluster=qa", http.StatusBadRequest},
		{"repeated same cluster", []string{"prod", "qa"}, "cluster=prod&cluster=prod", http.StatusBadRequest},
		{"repeated scope", []string{"prod", "qa"}, "scope=all&scope=all", http.StatusBadRequest},
		{"unknown scope", []string{"prod", "qa"}, "scope=some", http.StatusBadRequest},
		{"empty scope", []string{"prod", "qa"}, "scope=", http.StatusBadRequest},
		{"unnamed context configured", []string{""}, "cluster=current-context", http.StatusOK},
		{"unnamed context default", []string{""}, "", http.StatusOK},
		{"unnamed context as empty value", []string{""}, "cluster=", http.StatusOK},
		// --clusters a,b without --cluster configures the unnamed context first.
		{"unnamed first of several, empty", []string{"", "minikube", "opscart"}, "cluster=", http.StatusOK},
		{"unnamed first of several, named", []string{"", "minikube", "opscart"}, "cluster=current-context", http.StatusOK},
		{"named cluster beside unnamed", []string{"", "minikube", "opscart"}, "cluster=opscart", http.StatusOK},
		{"scope all beside unnamed", []string{"", "minikube", "opscart"}, "scope=all", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := scopeServer(t, tc.clusters...)
			for _, path := range []string{"/incidents", "/incidents/export.csv"} {
				target := path
				if tc.query != "" {
					target += "?" + tc.query
				}
				if got := serveThroughMux(srv, target); got != tc.want {
					t.Errorf("%s = %d, want %d", target, got, tc.want)
				}
			}
		})
	}
}

// Links generated for an unnamed current-context cluster must resolve back
// to it, never to another configured cluster.
func TestIncidentLinksForUnnamedContextResolve(t *testing.T) {
	srv := scopeServer(t, "")
	_, body := getIncidents(t, srv, "/incidents?cluster=current-context")
	links := investigateLinks(body)
	if len(links) != 1 {
		t.Fatalf("links = %v", links)
	}
	if got := serveThroughMux(srv, "/incidents?cluster=current-context&view=incident"); got != http.StatusOK {
		t.Fatalf("view switch for unnamed context = %d", got)
	}
}
