package compare

import (
	"net/http"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Probe handler types, as Kubernetes names them.
const (
	handlerHTTP    = "httpGet"
	handlerTCP     = "tcpSocket"
	handlerExec    = "exec"
	handlerGRPC    = "grpc"
	handlerUnknown = ""
)

func (c *comparer) probe(at Location, name string, ref, tgt *corev1.Probe) {
	if ref == nil && tgt == nil {
		return
	}
	at.Probe = name
	if !c.presence(FieldProbePresence, at, ref != nil, tgt != nil) {
		return
	}
	c.probeHandler(at, &ref.ProbeHandler, &tgt.ProbeHandler)
	c.number(FieldProbeInitialDelay, at, ref.InitialDelaySeconds, tgt.InitialDelaySeconds)
	c.number(FieldProbePeriod, at, ref.PeriodSeconds, tgt.PeriodSeconds)
	c.number(FieldProbeTimeout, at, ref.TimeoutSeconds, tgt.TimeoutSeconds)
	c.number(FieldProbeSuccessThreshold, at, ref.SuccessThreshold, tgt.SuccessThreshold)
	c.number(FieldProbeFailureThreshold, at, ref.FailureThreshold, tgt.FailureThreshold)
	optional(c, FieldProbeTerminationGrace, at, ref.TerminationGracePeriodSeconds, tgt.TerminationGracePeriodSeconds, formatInt64)
}

func handlerType(h *corev1.ProbeHandler) string {
	switch {
	case h.HTTPGet != nil:
		return handlerHTTP
	case h.TCPSocket != nil:
		return handlerTCP
	case h.Exec != nil:
		return handlerExec
	case h.GRPC != nil:
		return handlerGRPC
	}
	return handlerUnknown
}

// probeHandler compares the handler's own fields only when both sides use
// the same type: another type is one difference.
func (c *comparer) probeHandler(at Location, ref, tgt *corev1.ProbeHandler) {
	r, t := handlerType(ref), handlerType(tgt)
	if r == handlerUnknown || t == handlerUnknown {
		c.unavailable(FieldProbeHandler, at, ReasonUnrecognized)
		return
	}
	c.text(FieldProbeHandler, at, r, t)
	if r != t {
		return
	}
	switch r {
	case handlerHTTP:
		c.httpProbe(at, ref.HTTPGet, tgt.HTTPGet)
	case handlerTCP:
		c.port(at, ref.TCPSocket.Port, tgt.TCPSocket.Port)
		c.text(FieldProbeHost, at, ref.TCPSocket.Host, tgt.TCPSocket.Host)
	case handlerExec:
		c.protected(FieldProbeExecCommand, at, ref.Exec.Command, tgt.Exec.Command)
	case handlerGRPC:
		c.port(at, intstr.FromInt32(ref.GRPC.Port), intstr.FromInt32(tgt.GRPC.Port))
		c.text(FieldProbeGRPCService, at, grpcService(ref.GRPC), grpcService(tgt.GRPC))
	}
}

func (c *comparer) port(at Location, ref, tgt intstr.IntOrString) {
	optional(c, FieldProbePort, at, &ref, &tgt, formatPort)
}

// grpcService: Kubernetes defines an omitted service as the empty one.
func grpcService(g *corev1.GRPCAction) string {
	if g.Service == nil {
		return ""
	}
	return *g.Service
}

// splitQuery keeps the question mark with the query, so the split loses
// nothing.
func splitQuery(path string) (string, string) {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		return path[:i], path[i:]
	}
	return path, ""
}

func (c *comparer) httpProbe(at Location, ref, tgt *corev1.HTTPGetAction) {
	// A query string can carry a token, so only the path itself is shown.
	refPath, refQuery := splitQuery(ref.Path)
	tgtPath, tgtQuery := splitQuery(tgt.Path)
	c.text(FieldProbeHTTPPath, at, refPath, tgtPath)
	c.text(FieldProbeHTTPQuery, at, refQuery, tgtQuery)
	c.port(at, ref.Port, tgt.Port)
	c.text(FieldProbeHTTPScheme, at, string(ref.Scheme), string(tgt.Scheme))
	c.text(FieldProbeHost, at, ref.Host, tgt.Host)

	// Header names are case-insensitive. Several values of one name are one
	// ordered list, and the order of different names has no meaning.
	match(ref.HTTPHeaders, tgt.HTTPHeaders,
		func(h *corev1.HTTPHeader) string { return http.CanonicalHeaderKey(h.Name) },
		func(name string, r, t []*corev1.HTTPHeader) {
			at := at
			at.Item = name
			if !c.presence(FieldProbeHTTPHeader, at, len(r) > 0, len(t) > 0) {
				return
			}
			if slices.EqualFunc(r, t, func(a, b *corev1.HTTPHeader) bool { return a.Value == b.Value }) {
				c.same()
				return
			}
			hidden := Value{State: ValueProtected}
			c.differ(FieldProbeHTTPHeaderValue, at, hidden, hidden)
		})
}
