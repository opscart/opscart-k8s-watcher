package main

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Classifiers for the Kubernetes messages the local diagnosis reads: probe
// output, kubelet Killing and pull failures, scheduler and configuration
// errors. Each maps a message to fixed pkg/investigation reasons and bounded
// tokens; the message itself is read and never retained. What a reason means
// is decided in pkg/investigation.

const maxSchedulingBlockers = 8

var (
	nameToken       = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	keyToken        = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)
	taintKeyToken   = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9_./]{0,252}$`)
	missingObject   = regexp.MustCompile(`(?i)\b(secret|configmap) "([^"]{1,253})" not found`)
	missingKey      = regexp.MustCompile(`(?i)couldn't find key (\S{1,253}) in (secret|configmap) [^/\s]+/(\S{1,253})`)
	missingClaim    = regexp.MustCompile(`(?i)persistentvolumeclaim "([^"]{1,253})" not found`)
	countedBlocker  = regexp.MustCompile(`^(\d{1,6}) (.+)$`)
	taintKey        = regexp.MustCompile(`\{([^:}]+)`)
	evictedResource = regexp.MustCompile(`low on resource: ([a-z0-9.-]{1,63})`)
)

// probeOutput classifies the kubelet's probe failure output: an HTTP status
// only when the output is exactly the kubelet's HTTP failure text (httpStatus),
// otherwise a refused connection, a timeout or unclassified.
func probeOutput(output string) (status int, reason string) {
	if status = httpStatus(output); status != 0 {
		return status, ""
	}
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "connection refused"):
		return 0, investigation.ProbeRefused
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return 0, investigation.ProbeTimeout
	}
	return 0, investigation.ProbeOther
}

// probeKillKind reads the kubelet's "Container X failed liveness probe, will
// be restarted" Killing message, as investigationEvents does.
func probeKillKind(message string) string {
	lower := strings.ToLower(message)
	for _, kind := range []string{investigation.ProbeLiveness, investigation.ProbeStartup} {
		if strings.Contains(lower, "failed "+kind+" probe") {
			return kind
		}
	}
	return ""
}

// pullReason classifies a kubelet "Failed to pull image" message. Checks run
// from the most to the least specific wording, so a DNS failure inside a dial
// error is a DNS failure.
func pullReason(message string) string {
	lower := strings.ToLower(message)
	has := func(parts ...string) bool {
		for _, p := range parts {
			if strings.Contains(lower, p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("toomanyrequests", "429 too many requests", "rate limit"):
		return investigation.PullRateLimited
	case has("x509:", "certificate", "tls:"):
		return investigation.PullTLS
	case has("no such host", "server misbehaving", "temporary failure in name resolution"):
		return investigation.PullDNS
	case has("pull access denied", "requested access to the resource is denied"):
		return investigation.PullDenied
	case has("401 unauthorized", "unauthorized", "authentication required", "403 forbidden", "invalid username/password"):
		return investigation.PullAuthRejected
	case has("manifest unknown", "not found", "no such manifest"):
		return investigation.PullNotFound
	case has("connection refused", "i/o timeout", "network is unreachable", "no route to host", "connection reset",
		"context deadline exceeded", "dial tcp"):
		return investigation.PullConnectivity
	}
	return investigation.PullOther
}

// registryHost is the registry an image reference names: its first path
// component when that looks like a host, otherwise Docker Hub.
func registryHost(image string) string {
	first, _, nested := strings.Cut(image, "/")
	if !nested || !(strings.ContainsAny(first, ".:") || first == "localhost") {
		return "docker.io"
	}
	if !keyToken.MatchString(strings.ReplaceAll(first, ":", ".")) {
		return ""
	}
	return first
}

// schedulingBlocker is one classified reason of a FailedScheduling message.
type schedulingBlocker struct {
	reason, key, claim string
	nodes              int
}

// schedulingBlockers reads "0/3 nodes are available: 1 node(s) had
// untolerated taint {k: v}, 2 Insufficient cpu. preemption: ..." into
// distinct blockers in message order. The preemption summary repeats the
// nodes and is not read. Text that cannot be classified is one unclassified
// blocker, so a truncated message is never read as a complete one.
func schedulingBlockers(message string) []schedulingBlocker {
	text := strings.TrimSpace(message)
	if i := strings.Index(strings.ToLower(text), "preemption:"); i >= 0 {
		text = text[:i]
	}
	if _, rest, ok := strings.Cut(text, "nodes are available:"); ok {
		text = rest
	}
	text = strings.TrimSuffix(strings.TrimSpace(text), ".")
	var out []schedulingBlocker
	for _, part := range splitBlockers(text) {
		b := classifyBlocker(part)
		if b.reason == "" || containsBlocker(out, b) {
			continue
		}
		if len(out) == maxSchedulingBlockers {
			break
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		out = append(out, schedulingBlocker{reason: investigation.BlockerOther})
	}
	return out
}

// splitBlockers splits on ", " outside taint braces.
func splitBlockers(text string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '{':
			depth++
		case text[i] == '}' && depth > 0:
			depth--
		case depth == 0 && strings.HasPrefix(text[i:], ", "):
			parts = append(parts, text[start:i])
			start = i + 2
		}
	}
	return append(parts, text[start:])
}

func classifyBlocker(part string) schedulingBlocker {
	part = strings.TrimSpace(part)
	if part == "" {
		return schedulingBlocker{}
	}
	b := schedulingBlocker{reason: investigation.BlockerOther}
	if m := countedBlocker.FindStringSubmatch(part); m != nil {
		b.nodes, _ = strconv.Atoi(m[1])
		part = m[2]
	}
	lower := strings.ToLower(part)
	switch {
	case strings.HasPrefix(lower, "insufficient "):
		name := strings.TrimSpace(part[len("insufficient "):])
		switch {
		case name == "cpu":
			b.reason = investigation.BlockerCPU
		case name == "memory":
			b.reason = investigation.BlockerMemory
		case taintKeyToken.MatchString(name):
			b.reason, b.key = investigation.BlockerResource, name
		}
	case strings.Contains(lower, "too many pods"):
		b.reason = investigation.BlockerPods
	case strings.Contains(lower, "taint"):
		if m := taintKey.FindStringSubmatch(part); m != nil && taintKeyToken.MatchString(strings.TrimSpace(m[1])) {
			b.reason, b.key = investigation.BlockerTaint, strings.TrimSpace(m[1])
		}
	case strings.Contains(lower, "volume node affinity conflict"):
		b.reason = investigation.BlockerVolumeTopology
	case strings.Contains(lower, "node affinity") || strings.Contains(lower, "node selector"):
		b.reason = investigation.BlockerNodeSelection
	case strings.Contains(lower, "pod affinity") || strings.Contains(lower, "pod anti-affinity"):
		b.reason = investigation.BlockerPodAffinity
	case strings.Contains(lower, "unbound immediate persistentvolumeclaims"):
		b.reason, b.nodes = investigation.BlockerUnboundClaim, 0
	case missingClaim.MatchString(part):
		if name := missingClaim.FindStringSubmatch(part)[1]; nameToken.MatchString(name) {
			b.reason, b.claim, b.nodes = investigation.BlockerClaimNotFound, name, 0
		}
	case strings.Contains(lower, "unschedulable"):
		b.reason = investigation.BlockerUnschedulable
	}
	return b
}

func containsBlocker(list []schedulingBlocker, b schedulingBlocker) bool {
	for _, x := range list {
		if x.reason == b.reason && x.key == b.key && x.claim == b.claim {
			return true
		}
	}
	return false
}

// missingConfiguration reads a CreateContainerConfigError waiting message
// that names a missing Secret, ConfigMap or key. Names that are not
// Kubernetes object names, or keys that are not key tokens, are not read.
func missingConfiguration(message string) (investigation.Detail, bool) {
	kind := func(s string) string {
		if strings.EqualFold(s, "secret") {
			return "Secret"
		}
		return "ConfigMap"
	}
	if m := missingKey.FindStringSubmatch(message); m != nil && keyToken.MatchString(m[1]) && nameToken.MatchString(m[3]) {
		return investigation.Detail{Reason: investigation.ConfigKeyMissing, Key: m[1],
			Resource: investigation.Ref{Kind: kind(m[2]), Name: m[3]}}, true
	}
	if m := missingObject.FindStringSubmatch(message); m != nil && nameToken.MatchString(m[2]) {
		return investigation.Detail{Resource: investigation.Ref{Kind: kind(m[1]), Name: m[2]}}, true
	}
	return investigation.Detail{}, false
}

// evictionResource names the resource an eviction message reports as low.
func evictionResource(message string) string {
	if m := evictedResource.FindStringSubmatch(message); m != nil {
		return strings.TrimRight(m[1], ".")
	}
	return ""
}

// kubeReason keeps a Kubernetes reason only when it is a single bounded token.
func kubeReason(reason string) string {
	if r := warRoomAIReason(reason); r != "unknown" && r != "unavailable" && len(r) <= 64 {
		return r
	}
	return ""
}
