package investigation

import (
	"strings"
	"time"
)

// Operator-facing wording shared by the Kubernetes families. Every value it
// prints is a validated token from an observation or a fixed phrase.

// noun names a container by its role.
func (cv *containerView) noun() string {
	if cv.role != nil {
		return "Init container " + cv.name
	}
	return "Container " + cv.name
}

func (cv *containerView) lowerNoun() string {
	if cv.role != nil {
		return "init container " + cv.name
	}
	return "container " + cv.name
}

func runPhrase(o Observation) string {
	if o.Target.Recency == RecencyCurrent {
		return "current run"
	}
	return "previous run"
}

// exitPhrase is "Error, exit code 1", or the reason alone when the exit code
// is unknown.
func exitPhrase(d Detail) string {
	reason := d.Reason
	if reason == "" {
		reason = "an unreported reason"
	}
	if !d.ExitCodeKnown {
		return reason + " (exit code not reported)"
	}
	return reason + ", exit code " + itoa(d.ExitCode)
}

func atPhrase(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return " at " + t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func timeText(t time.Time) string {
	if t.IsZero() {
		return "an unreported time"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// itoa formats an integer without strconv, which the package's import
// allowlist excludes.
func itoa(n int) string {
	if n < 0 {
		return "-" + itoa(-n)
	}
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		if n /= 10; n == 0 {
			return string(b[i:])
		}
	}
}

// countText groups digits: 4712 is "4,712".
func countText(n int) string {
	s := itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return countText(n) + " " + many
}

// restartPhrase is " after 4,712 restarts" when the count is known.
func (cv *containerView) restartPhrase() string {
	if n, ok := cv.restarts(); ok && n > 0 {
		return " after " + plural(n, "restart", "restarts")
	}
	return ""
}

// logCommand is the kubectl read of a container's current or previous run's
// logs, or none when the pod is not named.
func logCommand(cv *containerView, previous bool) Command {
	if cv.pod.target.PodName == "" {
		return Command{}
	}
	return Command{Verb: VerbLogs, Kind: "pod", Name: cv.pod.target.PodName, Namespace: cv.pod.target.Namespace,
		Container: cv.name, Previous: previous}
}

// describeCommand is the kubectl read of the pod's description and events.
func describeCommand(p *podView) Command {
	if p.target.PodName == "" {
		return Command{}
	}
	return Command{Verb: VerbDescribe, Kind: "pod", Name: p.target.PodName, Namespace: p.target.Namespace}
}

// podNoun is "Pod checkout-7d9f" or "The pod".
func podNoun(p *podView) string {
	if p.target.PodName == "" {
		return "The pod"
	}
	return "Pod " + p.target.PodName
}

// probeEndpoint describes a configured probe handler, or the probe's kind
// when no configuration was observed.
func probeEndpoint(cfg Observation, configured bool) string {
	if !configured {
		return "the configured endpoint"
	}
	p := cfg.Detail.Probe
	port := ""
	if p.Port != "" {
		port = " on port " + p.Port
	}
	switch p.Handler {
	case HandlerHTTP:
		path := cfg.Detail.Path
		if path == "" {
			path = "/"
		}
		return "HTTP GET " + path + port
	case HandlerTCP:
		return "TCP connection" + port
	case HandlerGRPC:
		return "gRPC health check" + port
	case HandlerExec:
		return "an exec command"
	}
	return "its configured handler"
}

// probeTiming lists the configured timing values that are known.
func probeTiming(p ProbeDetail) string {
	var parts []string
	add := func(label string, v int, unit string) {
		if v > 0 {
			parts = append(parts, label+" "+itoa(v)+unit)
		}
	}
	add("initial delay", p.InitialDelay, "s")
	add("period", p.Period, "s")
	add("timeout", p.Timeout, "s")
	add("failure threshold", p.Threshold, "")
	return strings.Join(parts, ", ")
}

func quantityOr(q, unset string) string {
	if q == "" {
		return unset
	}
	return q
}
