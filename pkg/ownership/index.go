package ownership

import (
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
)

type objectKey struct{ namespace, name string }

// Index is a Parents built once from one cluster's already-acquired
// ReplicaSets and Jobs, so resolving every Pod of a scan costs map lookups,
// not Kubernetes reads. It is never shared across clusters.
//
// A nil input slice means that kind is not part of the evidence (the
// ClusterResources convention), so lookups report it unavailable rather
// than absent. The indexed objects are read-only by contract.
type Index struct {
	replicaSets map[objectKey]*appsv1.ReplicaSet
	jobs        map[objectKey]*batchv1.Job
}

// NewIndex indexes replicaSets and jobs by namespace and name.
func NewIndex(replicaSets []*appsv1.ReplicaSet, jobs []*batchv1.Job) *Index {
	x := &Index{}
	if replicaSets != nil {
		x.replicaSets = make(map[objectKey]*appsv1.ReplicaSet, len(replicaSets))
		for _, rs := range replicaSets {
			if rs != nil {
				x.replicaSets[objectKey{rs.Namespace, rs.Name}] = rs
			}
		}
	}
	if jobs != nil {
		x.jobs = make(map[objectKey]*batchv1.Job, len(jobs))
		for _, job := range jobs {
			if job != nil {
				x.jobs[objectKey{job.Namespace, job.Name}] = job
			}
		}
	}
	return x
}

// ReplicaSet implements Parents.
func (x *Index) ReplicaSet(namespace, name string) (*appsv1.ReplicaSet, bool) {
	if x == nil || x.replicaSets == nil {
		return nil, false
	}
	return x.replicaSets[objectKey{namespace, name}], true
}

// Job implements Parents.
func (x *Index) Job(namespace, name string) (*batchv1.Job, bool) {
	if x == nil || x.jobs == nil {
		return nil, false
	}
	return x.jobs[objectKey{namespace, name}], true
}

// Resolve resolves pod against this index. A nil Index resolves with no
// parent evidence.
func (x *Index) Resolve(pod *corev1.Pod) Identity {
	if x == nil {
		return Resolve(pod, nil)
	}
	return Resolve(pod, x)
}

// PodKey is the "namespace/name" key used for per-Pod identity maps.
func PodKey(namespace, name string) string { return namespace + "/" + name }

// ResolvePods resolves every Pod once, keyed by PodKey.
func (x *Index) ResolvePods(pods []*corev1.Pod) map[string]Identity {
	out := make(map[string]Identity, len(pods))
	for _, pod := range pods {
		if pod != nil {
			out[PodKey(pod.Namespace, pod.Name)] = x.Resolve(pod)
		}
	}
	return out
}
