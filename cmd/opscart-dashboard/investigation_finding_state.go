package main

import (
	"fmt"
	"net/url"
	"strings"
)

// staleFinding describes a live workload page opened for a finding the
// latest scan no longer lists, for example from a War Room row or an
// incident link captured before the pod's classification changed. The page
// still shows what Kubernetes reports for the pod now, but never takes
// another finding for the requested one: findings the scan does list for a
// pod of this name are offered as links, and each opens its own
// investigation, which validates it again.
type staleFinding struct {
	Requested string
	Current   []staleFindingLink
}

type staleFindingLink struct {
	Label, Href string
}

// staleFindingFor is the stale state of a pod page whose finding is not
// active. Without a scan nothing is known about the latest findings, so no
// stale state is claimed.
func staleFindingFor(scan *clusterScan, cluster, from, namespace, podName, issueType string) *staleFinding {
	if scan == nil {
		return nil
	}
	out := &staleFinding{Requested: issueTypeLabel(issueType)}
	seen := map[string]bool{}
	for _, issue := range collectWarRoomIssues(scan, 0) {
		pod, _, _ := strings.Cut(issue.Resource, "/")
		if issue.IsNode || issue.Namespace != namespace || pod != podName || issue.Type == issueType || seen[issue.Type] {
			continue
		}
		seen[issue.Type] = true
		resource := issue.Resource
		if issue.Container != "" {
			resource = pod + "/" + issue.Container
		}
		out.Current = append(out.Current, staleFindingLink{Label: issueTypeLabel(issue.Type),
			Href: investigationHref(cluster, from, namespace, resource, issue.Type)})
	}
	return out
}

// investigationHref is the Evidence tab of one pod finding, keeping the
// cluster and where the investigation was opened from.
func investigationHref(cluster, from, namespace, resource, issueType string) string {
	if from != "incidents" {
		from = "warroom"
	}
	return fmt.Sprintf("/investigate?pod=%s&ns=%s&type=%s&cluster=%s&from=%s", url.QueryEscape(resource),
		url.QueryEscape(namespace), url.QueryEscape(issueType), url.QueryEscape(cluster), from)
}
