package main

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"
)

var incidentsHrefRE = regexp.MustCompile(`href="(/incidents(?:\?[^"]*)?)"`)

// renderedIncidentLinks renders target through the real middleware chain and
// returns every link into the Incidents registry it contains.
func renderedIncidentLinks(t *testing.T, srv *server, target string) []string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.SetBasicAuth("reviewer", "reviewer-pass")
	rec := httptest.NewRecorder()
	srv.newMux().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s = %d", target, rec.Code)
	}
	var out []string
	for _, m := range incidentsHrefRE.FindAllStringSubmatch(rec.Body.String(), -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

// Every navigation entry point into Incidents must produce a URL the strict
// registry scope validation accepts.
func TestIncidentNavigationLinksResolve(t *testing.T) {
	for name, clusters := range map[string][]string{
		"multi":   {"minikube", "opscart"},
		"single":  {"minikube"},
		"unnamed": {""},
		// What --clusters minikube,opscart (without --cluster) configures.
		"unnamed first": {"", "minikube", "opscart"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := scopeServer(t, clusters...)
			for _, c := range clusters {
				setReporting(srv, c, scanWith(time.Now(), nil), time.Now())
			}
			ctx := displayName(clusters[0])
			pages := []string{"/", "/?cluster=" + ctx, "/warroom?cluster=" + ctx,
				"/infrastructure?cluster=" + ctx, "/namespaces?cluster=" + ctx,
				"/security?cluster=" + ctx, "/infrastructure?tab=capacity&cluster=" + ctx,
				"/settings?cluster=" + ctx, "/incidents?cluster=" + ctx}
			if len(clusters) > 1 {
				pages = append(pages, "/fleet", "/infrastructure?scope=all",
					"/namespaces?scope=all", "/incidents?scope=all")
			}
			seen := 0
			for _, page := range pages {
				for _, link := range renderedIncidentLinks(t, srv, page) {
					seen++
					if got := serveThroughMux(srv, link); got != http.StatusOK {
						t.Errorf("%s links to %s = %d", page, link, got)
					}
				}
			}
			if seen == 0 {
				t.Fatal("no Incidents links rendered")
			}
		})
	}
}
