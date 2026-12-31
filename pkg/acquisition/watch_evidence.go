package acquisition

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	appsv1 "k8s.io/client-go/kubernetes/typed/apps/v1"
	autoscalingv2 "k8s.io/client-go/kubernetes/typed/autoscaling/v2"
	batchv1 "k8s.io/client-go/kubernetes/typed/batch/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	discoveryv1 "k8s.io/client-go/kubernetes/typed/discovery/v1"
	networkingv1 "k8s.io/client-go/kubernetes/typed/networking/v1"
)

// This file gives the acquisition runtime positive evidence that a resource
// kind's informer has recovered from a failed LIST.
//
// client-go's reflector always LISTs, applies the result to the informer's
// store, and only then issues WATCH. A WATCH request that the API server
// accepts for a kind is therefore proof that kind's most recent LIST
// succeeded and was applied — including when that LIST returned an empty or
// unchanged set. Neither of those produces an event-handler callback (the
// informer treats an unchanged relist as a resync notification, which this
// runtime deliberately does not request), so event handlers alone cannot
// observe recovery.
//
// The informer factories are built on watchEvidenceClient, which forwards
// every call to the real client unchanged and reports each kind's WATCH
// outcome: success, or the error. Failed WATCH calls matter because client-go
// retries a refused or throttled (429) re-WATCH inside its watch loop without
// ever reaching WatchErrorHandler (see liveness.go). It performs no
// Kubernetes calls of its own and does not create resource events.

// watchEvidenceClient wraps client's typed accessors for the six API groups
// this package watches. All other methods are inherited unchanged.
type watchEvidenceClient struct {
	kubernetes.Interface
	report func(clusterstate.ResourceKind, error)
}

func (c watchEvidenceClient) CoreV1() corev1.CoreV1Interface {
	return coreEvidence{c.Interface.CoreV1(), c.report}
}
func (c watchEvidenceClient) AppsV1() appsv1.AppsV1Interface {
	return appsEvidence{c.Interface.AppsV1(), c.report}
}
func (c watchEvidenceClient) NetworkingV1() networkingv1.NetworkingV1Interface {
	return networkingEvidence{c.Interface.NetworkingV1(), c.report}
}
func (c watchEvidenceClient) BatchV1() batchv1.BatchV1Interface {
	return batchEvidence{c.Interface.BatchV1(), c.report}
}
func (c watchEvidenceClient) AutoscalingV2() autoscalingv2.AutoscalingV2Interface {
	return autoscalingEvidence{c.Interface.AutoscalingV2(), c.report}
}
func (c watchEvidenceClient) DiscoveryV1() discoveryv1.DiscoveryV1Interface {
	return discoveryEvidence{c.Interface.DiscoveryV1(), c.report}
}

// evidence reports one kind's WATCH outcomes.
type evidence struct {
	kind   clusterstate.ResourceKind
	report func(clusterstate.ResourceKind, error)
}

func (e evidence) observe(w watch.Interface, err error) (watch.Interface, error) {
	e.report(e.kind, err)
	if err != nil {
		return w, err
	}
	return newWatchedStream(w, func() { e.report(e.kind, errStreamInterrupted) }), nil
}

// errStreamInterrupted reports that an accepted WATCH ended in a way after
// which client-go backs off before it reads the kind again, although no
// request failed. Without this the kind would stay current with no watch
// running and changes missing.
var errStreamInterrupted = errors.New("watch stream interrupted")

// shortWatch is client-go's own limit: it treats a watch that ends sooner
// without any event as an error. A longer one it renews at once.
const shortWatch = time.Second

// watchedStream forwards a watch unchanged. It calls interrupted before the
// reflector can see an error event, such as 410 Gone, or the end of a short
// watch. A stream the reflector stopped itself is not interrupted.
type watchedStream struct {
	watch.Interface
	events chan watch.Event
	done   chan struct{}
	stop   sync.Once
}

func newWatchedStream(w watch.Interface, interrupted func()) *watchedStream {
	s := &watchedStream{Interface: w, events: make(chan watch.Event), done: make(chan struct{})}
	go s.forward(time.Now(), interrupted)
	return s
}

// forward ends when the source closes or the reflector stops the watch, which
// it always does once it has finished reading.
func (s *watchedStream) forward(start time.Time, interrupted func()) {
	defer close(s.events)
	delivered := false
	for event := range s.Interface.ResultChan() {
		if event.Type == watch.Error && !s.stopped() {
			interrupted()
		}
		select {
		case s.events <- event:
			delivered = true
		case <-s.done:
			return
		}
	}
	if !delivered && time.Since(start) < shortWatch && !s.stopped() {
		interrupted()
	}
}

func (s *watchedStream) stopped() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *watchedStream) ResultChan() <-chan watch.Event { return s.events }

func (s *watchedStream) Stop() {
	s.stop.Do(func() { close(s.done) })
	s.Interface.Stop()
}

type coreEvidence struct {
	corev1.CoreV1Interface
	report func(clusterstate.ResourceKind, error)
}

func (c coreEvidence) Nodes() corev1.NodeInterface {
	return nodeEvidence{c.CoreV1Interface.Nodes(), evidence{clusterstate.ResourceNodes, c.report}}
}
func (c coreEvidence) Pods(ns string) corev1.PodInterface {
	return podEvidence{c.CoreV1Interface.Pods(ns), evidence{clusterstate.ResourcePods, c.report}}
}
func (c coreEvidence) Namespaces() corev1.NamespaceInterface {
	return namespaceEvidence{c.CoreV1Interface.Namespaces(), evidence{clusterstate.ResourceNamespaces, c.report}}
}
func (c coreEvidence) PersistentVolumeClaims(ns string) corev1.PersistentVolumeClaimInterface {
	return pvcEvidence{c.CoreV1Interface.PersistentVolumeClaims(ns), evidence{clusterstate.ResourcePersistentVolumeClaims, c.report}}
}
func (c coreEvidence) PersistentVolumes() corev1.PersistentVolumeInterface {
	return pvEvidence{c.CoreV1Interface.PersistentVolumes(), evidence{clusterstate.ResourcePersistentVolumes, c.report}}
}
func (c coreEvidence) Services(ns string) corev1.ServiceInterface {
	return serviceEvidence{c.CoreV1Interface.Services(ns), evidence{clusterstate.ResourceServices, c.report}}
}
func (c coreEvidence) Events(ns string) corev1.EventInterface {
	return eventEvidence{c.CoreV1Interface.Events(ns), evidence{clusterstate.ResourcePodWarningEvents, c.report}}
}

type appsEvidence struct {
	appsv1.AppsV1Interface
	report func(clusterstate.ResourceKind, error)
}

func (c appsEvidence) Deployments(ns string) appsv1.DeploymentInterface {
	return deploymentEvidence{c.AppsV1Interface.Deployments(ns), evidence{clusterstate.ResourceDeployments, c.report}}
}
func (c appsEvidence) StatefulSets(ns string) appsv1.StatefulSetInterface {
	return statefulSetEvidence{c.AppsV1Interface.StatefulSets(ns), evidence{clusterstate.ResourceStatefulSets, c.report}}
}
func (c appsEvidence) DaemonSets(ns string) appsv1.DaemonSetInterface {
	return daemonSetEvidence{c.AppsV1Interface.DaemonSets(ns), evidence{clusterstate.ResourceDaemonSets, c.report}}
}
func (c appsEvidence) ReplicaSets(ns string) appsv1.ReplicaSetInterface {
	return replicaSetEvidence{c.AppsV1Interface.ReplicaSets(ns), evidence{clusterstate.ResourceReplicaSets, c.report}}
}

type networkingEvidence struct {
	networkingv1.NetworkingV1Interface
	report func(clusterstate.ResourceKind, error)
}

func (c networkingEvidence) Ingresses(ns string) networkingv1.IngressInterface {
	return ingressEvidence{c.NetworkingV1Interface.Ingresses(ns), evidence{clusterstate.ResourceIngresses, c.report}}
}
func (c networkingEvidence) NetworkPolicies(ns string) networkingv1.NetworkPolicyInterface {
	return networkPolicyEvidence{c.NetworkingV1Interface.NetworkPolicies(ns), evidence{clusterstate.ResourceNetworkPolicies, c.report}}
}

type batchEvidence struct {
	batchv1.BatchV1Interface
	report func(clusterstate.ResourceKind, error)
}

func (c batchEvidence) Jobs(ns string) batchv1.JobInterface {
	return jobEvidence{c.BatchV1Interface.Jobs(ns), evidence{clusterstate.ResourceJobs, c.report}}
}
func (c batchEvidence) CronJobs(ns string) batchv1.CronJobInterface {
	return cronJobEvidence{c.BatchV1Interface.CronJobs(ns), evidence{clusterstate.ResourceCronJobs, c.report}}
}

type autoscalingEvidence struct {
	autoscalingv2.AutoscalingV2Interface
	report func(clusterstate.ResourceKind, error)
}

func (c autoscalingEvidence) HorizontalPodAutoscalers(ns string) autoscalingv2.HorizontalPodAutoscalerInterface {
	return hpaEvidence{c.AutoscalingV2Interface.HorizontalPodAutoscalers(ns), evidence{clusterstate.ResourceHorizontalPodAutoscalers, c.report}}
}

type discoveryEvidence struct {
	discoveryv1.DiscoveryV1Interface
	report func(clusterstate.ResourceKind, error)
}

func (c discoveryEvidence) EndpointSlices(ns string) discoveryv1.EndpointSliceInterface {
	return endpointSliceEvidence{c.DiscoveryV1Interface.EndpointSlices(ns), evidence{clusterstate.ResourceEndpointSlices, c.report}}
}

// One Watch override per kind: the typed interfaces share no common
// supertype, so each needs its own method. Each only reports the outcome.

type nodeEvidence struct {
	corev1.NodeInterface
	ev evidence
}

func (w nodeEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.NodeInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type podEvidence struct {
	corev1.PodInterface
	ev evidence
}

func (w podEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.PodInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type namespaceEvidence struct {
	corev1.NamespaceInterface
	ev evidence
}

func (w namespaceEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.NamespaceInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type pvcEvidence struct {
	corev1.PersistentVolumeClaimInterface
	ev evidence
}

func (w pvcEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.PersistentVolumeClaimInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type pvEvidence struct {
	corev1.PersistentVolumeInterface
	ev evidence
}

func (w pvEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.PersistentVolumeInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type serviceEvidence struct {
	corev1.ServiceInterface
	ev evidence
}

func (w serviceEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.ServiceInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type eventEvidence struct {
	corev1.EventInterface
	ev evidence
}

func (w eventEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.EventInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type deploymentEvidence struct {
	appsv1.DeploymentInterface
	ev evidence
}

func (w deploymentEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.DeploymentInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type statefulSetEvidence struct {
	appsv1.StatefulSetInterface
	ev evidence
}

func (w statefulSetEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.StatefulSetInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type daemonSetEvidence struct {
	appsv1.DaemonSetInterface
	ev evidence
}

func (w daemonSetEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.DaemonSetInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type replicaSetEvidence struct {
	appsv1.ReplicaSetInterface
	ev evidence
}

func (w replicaSetEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.ReplicaSetInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type ingressEvidence struct {
	networkingv1.IngressInterface
	ev evidence
}

func (w ingressEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.IngressInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type networkPolicyEvidence struct {
	networkingv1.NetworkPolicyInterface
	ev evidence
}

func (w networkPolicyEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.NetworkPolicyInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type jobEvidence struct {
	batchv1.JobInterface
	ev evidence
}

func (w jobEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.JobInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type cronJobEvidence struct {
	batchv1.CronJobInterface
	ev evidence
}

func (w cronJobEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.CronJobInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type hpaEvidence struct {
	autoscalingv2.HorizontalPodAutoscalerInterface
	ev evidence
}

func (w hpaEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.HorizontalPodAutoscalerInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}

type endpointSliceEvidence struct {
	discoveryv1.EndpointSliceInterface
	ev evidence
}

func (w endpointSliceEvidence) Watch(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	wi, err := w.EndpointSliceInterface.Watch(ctx, o)
	return w.ev.observe(wi, err)
}
