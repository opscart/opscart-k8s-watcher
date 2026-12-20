package ownership

import (
	"fmt"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
)

// benchmarkSnapshot mirrors a busy cluster: most pods behind
// Deployment ReplicaSets, some CronJob runs, StatefulSet and DaemonSet
// pods, and a tail of standalone pods.
func benchmarkSnapshot(n int) ([]*corev1.Pod, []*appsv1.ReplicaSet, []*batchv1.Job) {
	var pods []*corev1.Pod
	var replicaSets []*appsv1.ReplicaSet
	var jobs []*batchv1.Job
	for i := 0; i < n; i++ {
		ns := fmt.Sprintf("ns-%d", i%20)
		switch i % 10 {
		case 0:
			pods = append(pods, pod(ns, fmt.Sprintf("bare-%d", i), fmt.Sprintf("p%d", i)))
		case 1:
			name := fmt.Sprintf("backup-%d", i)
			jobs = append(jobs, job(ns, name, "j"+name, controllerRef("CronJob", "backup", "cj")))
			pods = append(pods, pod(ns, name+"-x", fmt.Sprintf("p%d", i), controllerRef("Job", name, "j"+name)))
		case 2:
			pods = append(pods, pod(ns, fmt.Sprintf("db-%d", i), fmt.Sprintf("p%d", i), controllerRef("StatefulSet", "db", "sts")))
		case 3:
			pods = append(pods, pod(ns, fmt.Sprintf("agent-%d", i), fmt.Sprintf("p%d", i), controllerRef("DaemonSet", "agent", "ds")))
		default:
			rs := fmt.Sprintf("app-%d-7d8f9c6b5", i/10)
			if i%10 == 4 {
				replicaSets = append(replicaSets, replicaSet(ns, rs, "rs"+rs, controllerRef("Deployment", fmt.Sprintf("app-%d", i/10), "d"+rs)))
			}
			pods = append(pods, pod(ns, fmt.Sprintf("%s-%d", rs, i), fmt.Sprintf("p%d", i), controllerRef("ReplicaSet", rs, "rs"+rs)))
		}
	}
	return pods, replicaSets, jobs
}

func BenchmarkResolvePods(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		pods, replicaSets, jobs := benchmarkSnapshot(n)
		b.Run(fmt.Sprintf("pods=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				identities := NewIndex(replicaSets, jobs).ResolvePods(pods)
				if len(identities) != n {
					b.Fatalf("resolved %d of %d", len(identities), n)
				}
			}
		})
	}
}
