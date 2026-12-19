package analyzer

import (
	"fmt"
	"net"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// This file models the scheduler's NodePorts filter. A Pod's host ports are
// the (hostIP, protocol, hostPort) triples of container ports with a nonzero
// hostPort; ordinary container ports and Service ports reserve nothing. As in
// the scheduler's HostPortInfo, an empty hostIP is the wildcard 0.0.0.0 and an
// empty protocol is TCP; a wildcard reservation conflicts with every address
// on the same protocol and port, and a specific address conflicts with the
// wildcard and with itself.
//
// Configurations whose scheduler treatment is version-dependent or ambiguous
// are unsupported rather than guessed:
//
//   - hostPort on any init container: current schedulers count restartable
//     (sidecar) init containers and older ones count none;
//   - hostIP "::", which binds every IPv6 address but which the scheduler
//     compares as one specific address;
//   - a hostIP that is not a canonical IP address, a protocol other than TCP,
//     UDP or SCTP, or a port outside 1-65535.

const nodeOptimizationWildcardHostIP = "0.0.0.0"

type nodeOptimizationHostPort struct {
	ip       string
	protocol corev1.Protocol
	port     int32
}

func (port nodeOptimizationHostPort) String() string {
	return fmt.Sprintf("%d/%s on %s", port.port, port.protocol, port.ip)
}

// conflicts mirrors HostPortInfo.CheckConflict for one pair of reservations.
func (port nodeOptimizationHostPort) conflicts(other nodeOptimizationHostPort) bool {
	if port.port != other.port || port.protocol != other.protocol {
		return false
	}
	return port.ip == nodeOptimizationWildcardHostIP || other.ip == nodeOptimizationWildcardHostIP || port.ip == other.ip
}

func podDeclaresHostPorts(pod corev1.Pod) bool {
	for _, containers := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
		for _, container := range containers {
			for _, port := range container.Ports {
				if port.HostPort != 0 {
					return true
				}
			}
		}
	}
	return false
}

// nodeOptimizationPodHostPorts returns pod's host-port reservations in a
// deterministic order without duplicates, or why they cannot be modeled.
func nodeOptimizationPodHostPorts(pod corev1.Pod) ([]nodeOptimizationHostPort, string) {
	for _, container := range pod.Spec.InitContainers {
		for _, port := range container.Ports {
			if port.HostPort != 0 {
				return nil, "host ports on init containers are not modeled"
			}
		}
	}
	seen := make(map[nodeOptimizationHostPort]struct{})
	var ports []nodeOptimizationHostPort
	for _, container := range pod.Spec.Containers {
		for _, declared := range container.Ports {
			if declared.HostPort == 0 {
				continue
			}
			port, reason := normalizedHostPort(declared)
			if reason != "" {
				return nil, reason
			}
			if _, duplicate := seen[port]; duplicate {
				continue
			}
			seen[port] = struct{}{}
			ports = append(ports, port)
		}
	}
	sort.Slice(ports, func(i, j int) bool { return hostPortLess(ports[i], ports[j]) })
	return ports, ""
}

func normalizedHostPort(declared corev1.ContainerPort) (nodeOptimizationHostPort, string) {
	if declared.HostPort < 1 || declared.HostPort > 65535 {
		return nodeOptimizationHostPort{}, "host port outside 1-65535 is not modeled"
	}
	protocol := declared.Protocol
	switch protocol {
	case "":
		protocol = corev1.ProtocolTCP
	case corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP:
	default:
		return nodeOptimizationHostPort{}, "host port with an unrecognized protocol is not modeled"
	}
	ip := declared.HostIP
	switch {
	case ip == "" || ip == nodeOptimizationWildcardHostIP:
		ip = nodeOptimizationWildcardHostIP
	default:
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.String() != ip {
			return nodeOptimizationHostPort{}, "host port with a hostIP that is not a canonical IP address is not modeled"
		}
		if parsed.IsUnspecified() {
			return nodeOptimizationHostPort{}, "host port bound to the IPv6 unspecified address is not modeled"
		}
	}
	return nodeOptimizationHostPort{ip: ip, protocol: protocol, port: declared.HostPort}, ""
}

func hostPortLess(a, b nodeOptimizationHostPort) bool {
	if a.port != b.port {
		return a.port < b.port
	}
	if a.protocol != b.protocol {
		return a.protocol < b.protocol
	}
	return a.ip < b.ip
}

// firstHostPortConflict returns the first wanted reservation that conflicts
// with one already held, if any.
func firstHostPortConflict(wanted, held []nodeOptimizationHostPort) (nodeOptimizationHostPort, bool) {
	for _, port := range wanted {
		for _, other := range held {
			if port.conflicts(other) {
				return port, true
			}
		}
	}
	return nodeOptimizationHostPort{}, false
}

func hostPortWork(wanted, held []nodeOptimizationHostPort) int64 {
	if len(wanted) == 0 {
		return 0
	}
	return int64(len(wanted)) * int64(len(held)+1)
}

func hostPortSortValue(pod NodeOptimizationPodInput) string {
	parts := make([]string, 0, len(pod.hostPorts))
	for _, port := range pod.hostPorts {
		parts = append(parts, port.String())
	}
	return strings.Join(parts, "\x00")
}

// nodeOptimizationFixedHostPorts holds the reservations of a pool's fixed
// residents, DaemonSet and static Pods, by the node they stay on. reason is
// set when a resident's host ports cannot be modeled; Pods that need host
// ports in that pool are then not modeled either.
type nodeOptimizationFixedHostPorts struct {
	byNode map[string][]nodeOptimizationHostPort
	reason string
}

func (fixed *nodeOptimizationFixedHostPorts) add(pod corev1.Pod) {
	if !podDeclaresHostPorts(pod) {
		return
	}
	ports, reason := nodeOptimizationPodHostPorts(pod)
	if reason != "" {
		if fixed.reason == "" || reason < fixed.reason {
			fixed.reason = reason
		}
		return
	}
	if fixed.byNode == nil {
		fixed.byNode = make(map[string][]nodeOptimizationHostPort)
	}
	fixed.byNode[pod.Spec.NodeName] = append(fixed.byNode[pod.Spec.NodeName], ports...)
}

// withoutConflicts removes from eligible every node on which a
// fixed resident already holds a reservation that conflicts with ports.
// Fixed residents stay where they are, so this is node eligibility, exactly
// like a taint the Pod does not tolerate.
func (fixed *nodeOptimizationFixedHostPorts) withoutConflicts(eligible []string, ports []nodeOptimizationHostPort) []string {
	if len(ports) == 0 || len(fixed.byNode) == 0 {
		return eligible
	}
	kept := make([]string, 0, len(eligible))
	for _, name := range eligible {
		if _, conflict := firstHostPortConflict(ports, fixed.byNode[name]); !conflict {
			kept = append(kept, name)
		}
	}
	return kept
}

// hostPortPlacementAllowed checks a relocated Pod's reservations against those
// of Pods already assigned to the same bin in this attempt.
func hostPortPlacementAllowed(pod NodeOptimizationPodInput, held []nodeOptimizationHostPort, nodeName string) (bool, string) {
	port, conflict := firstHostPortConflict(pod.hostPorts, held)
	if !conflict {
		return true, ""
	}
	return false, fmt.Sprintf(
		"host port %s for pod %s is already reserved on candidate node %s by a Pod placed earlier in this simulation",
		port, podDisplayName(pod), nodeName,
	)
}
