package main

import (
	"cmp"
	"slices"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	corev1 "k8s.io/api/core/v1"
)

// Candidates borrow informer objects only inside the builder. Compact in
// batches so temporary pod selection holds at most twice the retention cap.
type readinessCandidate struct {
	pod    *corev1.Pod
	probe  bool
	latest time.Time
}

func compactReadiness(items []readinessCandidate) []readinessCandidate {
	slices.SortFunc(items, func(a, b readinessCandidate) int {
		if a.probe != b.probe {
			if a.probe {
				return -1
			}
			return 1
		}
		if order := b.latest.Compare(a.latest); order != 0 {
			return order
		}
		if order := cmp.Compare(a.pod.Namespace, b.pod.Namespace); order != 0 {
			return order
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})
	return items[:min(len(items), readinessMaxPods)]
}

func (p *readinessProjection) selectPods(pods []*corev1.Pod, byUID map[string][]podEvent) {
	var items []readinessCandidate
	count := 0
	for _, pod := range pods {
		if pod == nil {
			continue
		}
		candidate := readinessCandidate{pod: pod}
		joined := false
		for _, ev := range byUID[string(pod.UID)] {
			if ev.key != pod.Namespace+"/"+pod.Name {
				continue
			}
			joined = true
			p.unjoinedEvents--
			if ev.why == eventAccepted {
				candidate.probe = true
				if ev.probe.at.After(candidate.latest) {
					candidate.latest = ev.probe.at
				}
			}
		}
		if !joined && !needsReadinessStatus(pod) {
			continue
		}
		count++
		if len(items) == 0 {
			items = make([]readinessCandidate, 0, min(len(pods), 2*readinessMaxPods))
		}
		items = append(items, candidate)
		if len(items) == 2*readinessMaxPods {
			items = compactReadiness(items)
		}
	}
	items = compactReadiness(items)
	p.podsDropped = count - len(items)
	for _, item := range items {
		pod := item.pod
		key := pod.Namespace + "/" + pod.Name
		containers, truncated := readinessContainers(pod)
		rp := readinessPod{uid: string(pod.UID), containers: containers, containersTruncated: truncated,
			podScoped: ownership.Resolve(pod, nil).PodScoped()}
		for _, ev := range byUID[rp.uid] {
			if ev.key == key {
				rp.add(ev)
				if len(rp.probes) == 2*readinessMaxProbes {
					rp.probes = newestProbes(rp.probes, &rp.excluded)
				}
			}
		}
		rp.probes = newestProbes(rp.probes, &rp.excluded)
		p.pods[key] = rp
	}
}

func needsReadinessStatus(pod *corev1.Pod) bool {
	if len(pod.Spec.Containers) > readinessMaxContainers {
		return true
	}
	for i := range pod.Spec.Containers {
		c := readinessStatus(pod, pod.Spec.Containers[i].Name)
		if !c.statusKnown || !c.ready {
			return true
		}
	}
	return false
}

// At most 16 spec names are checked. Avoid copying whole status records
// into a temporary map on every pod, including healthy pods.
func readinessStatus(pod *corev1.Pod, name string) readinessContainer {
	found := -1
	for i := range pod.Status.ContainerStatuses {
		if pod.Status.ContainerStatuses[i].Name != name {
			continue
		}
		if found >= 0 {
			return readinessContainer{name: name}
		}
		found = i
	}
	if found < 0 {
		return readinessContainer{name: name}
	}
	return currentStatus(name, pod.Status.ContainerStatuses[found])
}
