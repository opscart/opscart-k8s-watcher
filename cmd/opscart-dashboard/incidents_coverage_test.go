package main

import (
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestIncidentsClusterCoverage(t *testing.T) {
	for _, clusters := range []int{3, 11, 50} {
		t.Run(fmt.Sprintf("%d clusters", clusters), func(t *testing.T) {
			srv := multiClusterFixture(t, clusters)
			_, body := getIncidents(t, srv, "/incidents?scope=all")
			main := body[strings.Index(body, "<main"):]
			if strings.Count(main, `href="/warroom?scope=all"`) != 1 || !strings.Contains(main, "Open All Clusters War Room") {
				t.Error("missing the one All Clusters War Room button")
			}
			details := regexp.MustCompile(`(?s)<details class="oc-panel ir-clusters.*?</details>`).FindString(main)
			if strings.HasPrefix(details, "<details open") || strings.Count(details, "<li") != clusters {
				t.Error("coverage must be collapsed and list every cluster")
			}
			if got := strings.Count(main, `href="/warroom?cluster=`); got != clusters || strings.Count(details, `href="/warroom?cluster=`) != clusters {
				t.Errorf("%d individual War Room links, want %d, all inside the details", got, clusters)
			}
			summary, _, _ := strings.Cut(details, "</summary>")
			attention := clusters >= 11
			if strings.Contains(summary, "1 Stale") != attention || strings.Contains(summary, "stale-staging") != attention ||
				strings.Contains(summary, "1 Unavailable") != attention || strings.Contains(summary, "unavailable-dr") != attention {
				t.Error("collapsed summary does not name exactly the clusters needing attention")
			}
		})
	}
}

func TestIncidentsPageSizes(t *testing.T) {
	srv := multiClusterFixture(t, 11)
	total := fixtureWorkloads + 1 // the stale cluster's retained record
	for _, view := range []struct{ param, noun, row string }{
		{"", "resources", `<tbody class="ir-group`}, {"&view=incident", "incident records", `<tr class="ir-rec`},
	} {
		for _, size := range pageSizes {
			path := fmt.Sprintf("/incidents?scope=all&per_page=%d%s", size, view.param)
			shown := 0
			for page := 1; page <= (total+size-1)/size; page++ {
				_, body := getIncidents(t, srv, fmt.Sprintf("%s&page=%d", path, page))
				shown += strings.Count(body, view.row)
				if want := fmt.Sprintf("Showing %d–%d of %d %s", (page-1)*size+1, min(page*size, total), total, view.noun); !strings.Contains(body, want) {
					t.Fatalf("%s page %d: missing %q", path, page, want)
				}
			}
			if shown != total {
				t.Errorf("%s: %d rows over all pages, want %d", path, shown, total)
			}
		}
	}
	_, body := getIncidents(t, srv, "/incidents?scope=all&page=9223372036854775807")
	if !strings.Contains(body, "Showing 351–363 of 363 resources") || strings.Count(body, `<tbody class="ir-group`) != 13 {
		t.Error("page past the end does not show the last page")
	}
	_, body = getIncidents(t, srv, "/incidents?scope=all&per_page=5000")
	if !strings.Contains(body, "Showing 1–25 of 363 resources") {
		t.Error("unsupported page size not bounded to the default")
	}
	q := parseIncidentsQuery(httptest.NewRequest("GET", "/incidents?scope=all&per_page=10&severity=high&page=3", nil).URL.Query(), true, "")
	if href := q.ExportHref(); strings.Contains(href, "page") || !strings.Contains(href, "severity=high") {
		t.Errorf("export link %q must keep filters and ignore pagination", href)
	}
	for name, href := range map[string]string{"size": q.SizeHref(50), "view": q.ViewHref(incidentViewIncident), "clear": q.ClearHref(), "sort": q.SortHref("severity")} {
		if strings.Contains(href, "&page=") || !strings.Contains(href, "per_page=") {
			t.Errorf("%s link %q must return to the first page and keep the page size", name, href)
		}
	}
	if href := q.PageHref(4); !strings.Contains(href, "page=4") || !strings.Contains(href, "per_page=10") || !strings.Contains(href, "severity=high") {
		t.Errorf("page link %q lost state", href)
	}
}
