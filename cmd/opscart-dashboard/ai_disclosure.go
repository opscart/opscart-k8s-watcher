package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

var errDisclosure = errors.New("evidence cannot be disclosed under the current AI policy")

// Only the dashboard's server-resolved capture may supply Kubernetes names.
// Names in log prose have no such provenance. Never mutate the scan, the local
// issue identity or the stable representation used for cache comparisons.
func (srv *server) externalEvidence(c warRoomAICapture) (aianalysis.AnalysisRequest, error) {
	r, issue := c.Request, c.Selection.Issue
	if !srv.permitsAIRequest(r) {
		return r, errAILogTransmissionBlocked
	}
	if _, err := validateAndEncodeWarRoomAIRequest(r); err != nil {
		return r, err
	}
	if srv.aiRuntime == nil || c.Selection.Selector == "" || !warRoomAISupports(issue) || r.IssueType != store.CanonicalIssueType(issue.Type) ||
		r.ResourceKind != issue.WorkloadKind || r.ResourceName != issue.WorkloadName || r.Namespace != issue.Namespace ||
		r.Severity != issue.Severity || r.Cluster == "" || r.ResourceName == "" || r.ReopenCount < 0 || r.FirstDetected.IsZero() ||
		!resourceKind.MatchString(r.ResourceKind) || !severityLevel.MatchString(r.Severity) ||
		r.Evidence[0].Summary != "Selected issue identity" || r.Evidence[0].Details != selectedIssueDetails(issue) {
		return r, errDisclosure
	}

	// Scope aliases to an episode. The random runtime key never leaves the process.
	p := srv.investigationPolicy(c)
	for _, item := range r.Evidence {
		if item.Type == aianalysis.EvidenceLogExcerpt {
			_, body, _ := strings.Cut(item.Details, "\n")
			p.protectIdentifiers(body)
		}
		if item.Summary == "Target container configuration" {
			for _, part := range strings.Split(item.Details, "; ") {
				if name, ok := strings.CutPrefix(part, "secret_ref="); ok {
					p.protect(name, "SECRET")
				}
			}
		}
	}
	if issue.IsNode {
		p.protect(r.ResourceName, "NODE")
	}
	p.protect(r.Cluster, "CLUSTER")
	r.Cluster = p.alias("CLUSTER", r.Cluster)
	r.ResourceName = p.name(r.ResourceName)
	r.Namespace = p.name(r.Namespace)
	r.Evidence = cloneEvidenceItems(r.Evidence)
	for i, item := range r.Evidence {
		projected, ok := p.item(item, r.IncidentInvestigation)
		if !ok || i > 0 && item.Summary == "Selected issue identity" {
			return r, errDisclosure
		}
		r.Evidence[i] = projected
	}
	if _, err := validateAndEncodeWarRoomAIRequest(r); err != nil {
		return r, err
	}
	return r, nil
}

func (srv *server) investigationPolicy(c warRoomAICapture) externalPolicy {
	p := externalPolicy{
		key:       srv.aiRuntime.aliasKey,
		scope:     signalEpisodeKey(c.Selection.Selector, c.Request.FirstDetected, c.Request.ReopenCount),
		protected: make(map[string]string),
		services:  make(map[string]bool),
	}
	if srv.disclosureMode == aianalysis.DisclosureBalanced {
		p.masks = srv.aiRuntime.masks
	}
	for _, name := range c.Services {
		if p.name(name) == name {
			p.services[name] = true
		}
	}
	return p
}

type externalPolicy struct {
	key       [32]byte
	scope     string
	protected map[string]string
	// services are the Services the same scan saw in the issue's namespace.
	// That one exists says nothing about whether the workload uses it.
	services map[string]bool
	secrets  excerptSecrets   // credentials the log being read labels
	issued   map[string]bool  // aliases given out while an excerpt is read; nil otherwise
	masks    *identifierMasks // partial forms in Balanced mode; nil in Strict
	doubtful map[string]bool  // words the log puts right after a word for a credential
}

func (p externalPolicy) alias(kind, value string) string {
	mac := hmac.New(sha256.New, p.key[:])
	mac.Write([]byte(p.scope + "\x00" + kind + "\x00" + strings.ToLower(value)))
	alias := "[" + kind + "_" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(mac.Sum(nil)[:10]) + "]"
	if p.issued != nil {
		p.issued[alias] = true
	}
	if p.masks != nil && (kind == "IP" || kind == "USER") {
		partial := ""
		if kind == "IP" {
			partial = partialAddress(value)
		}
		p.masks.note(p.scope, alias, partial)
	}
	return alias
}

// host stands for a host name: itself when it is exactly the name of a
// Service in the issue's namespace, else an alias.
func (p externalPolicy) host(value string) string {
	kind := p.protected[strings.ToLower(value)]
	switch {
	case kind != "" && kind != "HOST":
		return p.alias(kind, value)
	case p.services[value]:
		return value
	case identifierKind(value) == "IP":
		return p.alias("IP", value)
	}
	return p.alias("HOST", value)
}

// user stands for a user name. login reports one that a database or service
// itself refused.
func (p externalPolicy) user(value string, login bool) string {
	alias := p.alias("USER", value)
	switch {
	case p.masks == nil || !login:
	case p.secrets.has(value):
		p.masks.hide(p.scope, alias) // the login is also a password
	default:
		p.masks.note(p.scope, alias, partialLogin(value))
	}
	return alias
}

func (p externalPolicy) protect(value, kind string) {
	if value != "" {
		p.protected[strings.ToLower(value)] = kind
	}
}

var (
	resourceKind  = regexp.MustCompile(`^(Pod|Deployment|ReplicaSet|StatefulSet|DaemonSet|Job|CronJob|ReplicationController|Node|Namespace)$`)
	severityLevel = regexp.MustCompile(`^(critical|high|medium|low|warning)$`)
	safeResource  = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	sensitiveName = regexp.MustCompile(`(?i)(?:^|-)(?:akia|asia|eyj|xox)|(?:^|-)(?:app(?:lication)?-?id|client-?id|(?:tenant|subscription|account|principal|directory|object)(?:-?id)?|secret|password|passwd|credential|bearer|token|api-?key|sk|ghp|xox[a-z]*|user|customer)(?:-|$)|[0-9]{8}|[a-f0-9]{16}|[a-z0-9]{24}|(?:[0-9]{1,3}-){3}[0-9]{1,3}`)
)

func (p externalPolicy) name(s string) string {
	if s == "" {
		return ""
	}
	if kind := p.protected[strings.ToLower(s)]; kind != "" {
		return p.alias(kind, s)
	}
	if kind := identifierKind(s); kind != "" {
		return p.alias(kind, s)
	}
	if len(s) > 63 || !safeResource.MatchString(s) || sensitiveName.MatchString(scheduledRun.ReplaceAllString(s, "$1")) && !componentName(s) {
		return p.alias("RESOURCE", s)
	}
	if masked, why := logsignal.RedactCredentials(s); masked != s || len(why) > 0 {
		return p.alias("RESOURCE", s)
	}
	return s
}

var (
	// scheduledRun is the date or the minute a CronJob puts in a Job's name.
	scheduledRun = regexp.MustCompile(`-(?:20[2-9]\d[01]\d[0-3]\d|2[89]\d{6}|3[0-5]\d{6})(-|$)`)
	// replicaEnd is what a controller adds to the names of its Pods.
	replicaEnd = regexp.MustCompile(`(?:-[bcdfghjklmnpqrstvwxz2456789]{8,10})?-[bcdfghjklmnpqrstvwxz2456789]{5}$|-\d{1,3}$`)
	component  = regexp.MustCompile(`^(?:service|svc|api|controller|operator|rotator|manager|worker|reset|server|gateway|proxy|sync|job|store|cache|db|database|queue|consumer|producer|processor|scheduler|web|ui|frontend|backend|agent|adapter|handler|exporter|migration|monitor|cleanup|webhook|issuer|refresher|provider|portal|registry)$`)
	// subject words make a name sensitive when something else could be the
	// user, tenant or key they announce.
	subject = regexp.MustCompile(`^(?:user|customer|tenant|subscription|account|principal|directory|object|secret|password|credential|token|api|key|client|app|application)$`)
)

// componentName reports a name that says what a program does, such as
// user-service or token-refresher, and leaves no part that could name whom
// or what it serves.
func componentName(name string) bool {
	parts := strings.Split(replicaEnd.ReplaceAllString(name, ""), "-")
	if len(parts) < 2 || !component.MatchString(parts[len(parts)-1]) {
		return false
	}
	for _, part := range parts {
		if !component.MatchString(part) && !subject.MatchString(part) {
			return false
		}
	}
	return true
}

// Each summary has one producer and a closed set of fields. Adding a new
// producer requires declaring its grammar here, even for structured-only AI.
type evidenceShape struct {
	kind aianalysis.EvidenceType
	keys string
	live bool
}

var externalShapes = map[string]evidenceShape{
	"Selected issue identity":                  {aianalysis.EvidenceObservation, "resource_kind resource_name focus_pod ownership container", false},
	"Observed pod counts":                      {aianalysis.EvidenceMetric, "restart_count resource_age_days", false},
	"Privileged container observed":            {aianalysis.EvidenceConfiguration, "privileged", false},
	"NetworkPolicy coverage observed":          {aianalysis.EvidenceConfiguration, "pod_count policy_count coverage_gap_pod_count ingress_restricted egress_restricted default_deny_ingress default_deny_egress", false},
	"Namespace activity counts observed":       {aianalysis.EvidenceMetric, "namespace_age_days pod_count all_pods_idle", false},
	"Node condition observed":                  {aianalysis.EvidenceObservation, "condition status colocated_workload_count colocated_pod_count last_transition_time", false},
	"Pod snapshot evidence availability":       {aianalysis.EvidenceObservation, "pod_snapshot warning_events", false},
	"Pod snapshot observation":                 {aianalysis.EvidenceObservation, "pod_phase observed_container_count target_container matching_container_count warning_events_observed warning_events_included warning_events", false},
	"Target container runtime observation":     {aianalysis.EvidenceObservation, "container ready current_state waiting_reason last_termination_reason last_termination_exit_code restart_count", false},
	"Target container resources and probes":    {aianalysis.EvidenceConfiguration, "container cpu_request memory_request cpu_limit memory_limit liveness_probe readiness_probe startup_probe", false},
	"Warning Event observation":                {aianalysis.EvidenceEvent, "reason count age_seconds", false},
	"Live pod":                                 {aianalysis.EvidenceObservation, "source_unavailable", true},
	"Pod scheduling":                           {aianalysis.EvidenceObservation, "scheduled reason", true},
	"Target container configuration":           {aianalysis.EvidenceConfiguration, "container pod_controller role exit_code config_map_ref secret_ref readiness_probe readiness_port readiness_path liveness_probe liveness_port liveness_path startup_probe startup_port startup_path", true},
	"PVC inspection limit":                     {aianalysis.EvidenceObservation, "additional_claims_not_inspected", true},
	"Referenced persistent volume claim":       {aianalysis.EvidenceConfiguration, "pod claim phase storage_class source_unavailable", true},
	"Pod events":                               {aianalysis.EvidenceObservation, "source_unavailable", true},
	"PersistentVolumeClaim events":             {aianalysis.EvidenceObservation, "source_unavailable", true},
	"Pod event":                                {aianalysis.EvidenceEvent, "reason observed_at probe probe_http_status kubelet_restart_trigger scheduler_blocker count", true},
	"PersistentVolumeClaim event":              {aianalysis.EvidenceEvent, "reason observed_at probe probe_http_status kubelet_restart_trigger scheduler_blocker count", true},
	"Container log availability":               {aianalysis.EvidenceObservation, "container run observed_restart_count observed waiting_reason source_unavailable", true},
	"Selected sanitized container log excerpt": {aianalysis.EvidenceLogExcerpt, "container run observed_restart_count observed log_position", true},
}

func (p externalPolicy) item(item aianalysis.EvidenceItem, incident bool) (aianalysis.EvidenceItem, bool) {
	if item.Type == aianalysis.EvidenceLogSignals {
		return item, !incident && validSignalRecord(item)
	}
	shape, ok := externalShapes[item.Summary]
	if item.Summary == "Referenced persistent volume claim" && strings.Contains(item.Details, "; source_unavailable=") {
		shape.kind = aianalysis.EvidenceObservation
	}
	if !ok || item.Type != shape.kind || shape.live && !incident {
		return item, false
	}
	head, body, multiline := strings.Cut(item.Details, "\n")
	excerpt := item.Type == aianalysis.EvidenceLogExcerpt
	if item.ContainerOutput && !excerpt && item.Summary != "Container log availability" {
		return item, false
	}
	if excerpt != multiline || excerpt && (!item.ContainerOutput || body == "") {
		return item, false
	}
	fields := strings.Split(head, "; ")
	seen := map[string]bool{}
	for i, field := range fields {
		k, v, ok := strings.Cut(field, "=")
		if !ok || v == "" || strings.ContainsAny(v, ";=\r") || !strings.Contains(" "+shape.keys+" ", " "+k+" ") || strings.Contains(k, " ") ||
			seen[k] && k != "secret_ref" && k != "config_map_ref" {
			return item, false
		}
		seen[k] = true
		value := p.field(k, v)
		if value == "" {
			return item, false
		}
		fields[i] = k + "=" + value
	}
	item.Details = strings.Join(fields, "; ")
	if excerpt {
		if !seen["container"] || !seen["run"] || !seen["observed_restart_count"] {
			return item, false
		}
		body = p.excerpt(body)
		if p.masks != nil {
			body = p.masks.render(p.scope, body)
		}
		if showsAddress(body) {
			return item, false
		}
		item.Details += "\n" + body
	}
	// EventContainer is local validation metadata. Keep comparisons aligned
	// with any aliased container in the provider evidence.
	item.EventContainer = p.name(item.EventContainer)
	return item, true
}

var (
	aiCount     = regexp.MustCompile(`^(?:-?[0-9]{1,10}|none_observed|unknown|not_applicable)$`)
	aiQuantity  = regexp.MustCompile(`^(?:unknown|unspecified|[0-9]{1,19}(?:[.][0-9]+)?(?:[eE][+-]?[0-9]+|[numkKMGTPE]i?)?)$`)
	aiTime      = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	aiOwnership = regexp.MustCompile(`^(partial|unknown)( \((parent_evidence_unavailable|parent_unobserved|parent_uid_mismatch|conflicting_controllers|malformed_reference|pod_unobserved)\))?$`)
	aiReason    = regexp.MustCompile(`^(none_observed|unknown|unavailable|not_applicable|Unhealthy|Killing|BackOff|Started|Failed|FailedMount|FailedScheduling|FailedAttachVolume|FailedCreatePodSandBox|Unschedulable|FailedBinding|ProvisioningFailed|WaitForFirstConsumer|FailedToRetrieveImagePullSecret|CrashLoopBackOff|OOMKilled|Error|Completed|ContainerCreating|ContainerCannotRun|StartError|CreateContainerConfigError|CreateContainerError|ImagePullBackOff|ErrImagePull|InvalidImageName|PodInitializing|Evicted|DeadlineExceeded|RunContainerError|ContainerStatusUnknown)$`)
	aiFixed     = regexp.MustCompile(`^(true|false|unknown|True|False|Unknown|Pending|Running|Succeeded|Failed|Bound|Lost|Ready|MemoryPressure|DiskPressure|PIDPressure|NetworkUnavailable|running|waiting|terminated|unavailable|not_observed|absent|http_get|exec|grpc|tcp_socket|readiness|liveness|startup|liveness_probe_failure|startup_probe_failure|unbound_pvc|init|previous|current|empty_log_stream|no_shareable_diagnostic_excerpt|failures_followed_by_success_or_handled|only_isolated_failures_in_ready_container|exit_status_only|access_denied|not_found|timed_out|canceled|log_not_retained|read_failed|run_changed_during_read|run_not_confirmed|before_unexamined_records|pod_replaced_since_scan|no_unambiguous_container|container_excluded|container_status_not_observed|current_run_not_running|no_observed_container_run|run_unknown|log_reads_disabled)$`)
)

func (p externalPolicy) field(k, v string) string {
	switch k {
	case "run":
		if v == "current" || v == "previous" {
			return v
		}
	case "resource_kind":
		if resourceKind.MatchString(v) {
			return v
		}
	case "resource_name", "container", "target_container", "focus_pod", "config_map_ref", "secret_ref", "pod", "claim", "storage_class":
		return p.name(v)
	case "pod_controller":
		kind, name, ok := strings.Cut(v, "/")
		if ok && resourceKind.MatchString(kind) && name != "" {
			return kind + "/" + p.name(name)
		}
		return p.alias("CONTROLLER", v)
	case "reason", "waiting_reason", "last_termination_reason":
		if protected := p.protected[strings.ToLower(v)]; protected != "" {
			return p.alias(protected, v)
		}
		if kind := identifierKind(v); kind != "" {
			return p.alias(kind, v)
		}
		if aiReason.MatchString(v) {
			return v
		}
		return p.alias("REASON", v)
	case "ownership":
		if aiOwnership.MatchString(v) {
			return v
		}
	case "observed_at", "last_transition_time":
		if aiTime.MatchString(v) {
			return v
		}
	case "cpu_request", "memory_request", "cpu_limit", "memory_limit":
		if aiQuantity.MatchString(v) {
			return v
		}
	case "readiness_port", "liveness_port", "startup_port":
		if !numericPort.MatchString(v) {
			return p.name(v)
		}
		return v
	case "readiness_path", "liveness_path", "startup_path":
		return p.probe(v)
	case "restart_count", "resource_age_days", "pod_count", "policy_count", "coverage_gap_pod_count", "namespace_age_days", "colocated_workload_count", "colocated_pod_count", "observed_container_count", "matching_container_count", "warning_events_observed", "warning_events_included", "last_termination_exit_code", "count", "age_seconds", "exit_code", "probe_http_status", "observed_restart_count":
		if aiCount.MatchString(v) {
			return v
		}
	default:
		if aiFixed.MatchString(v) {
			return v
		}
	}
	return ""
}
