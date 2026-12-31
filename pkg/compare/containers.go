package compare

import (
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// podTemplate compares what every workload kind shares.
func (c *comparer) podTemplate(ref, tgt *corev1.PodSpec) {
	pod := Location{}
	c.text(FieldPodServiceAccount, pod, serviceAccount(ref), serviceAccount(tgt))
	optional(c, FieldPodAutomountToken, pod, ref.AutomountServiceAccountToken, tgt.AutomountServiceAccountToken, formatBool)
	c.text(FieldPodRestartPolicy, pod, string(ref.RestartPolicy), string(tgt.RestartPolicy))
	c.initOrder(ref.InitContainers, tgt.InitContainers)
	c.containers(ref, tgt)
	c.volumes(ref.Volumes, tgt.Volumes)
}

func formatBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// serviceAccount resolves the omitted name: Kubernetes runs such a Pod as
// the namespace's "default" service account.
func serviceAccount(spec *corev1.PodSpec) string {
	if spec.ServiceAccountName == "" {
		return "default"
	}
	return spec.ServiceAccountName
}

// container is one container with its lifecycle category.
type container struct {
	kind ContainerType
	spec *corev1.Container
}

func containersOf(spec *corev1.PodSpec) []container {
	out := make([]container, 0, len(spec.Containers)+len(spec.InitContainers))
	for i := range spec.Containers {
		out = append(out, container{ContainerRegular, &spec.Containers[i]})
	}
	for i := range spec.InitContainers {
		c := &spec.InitContainers[i]
		kind := ContainerInit
		if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			kind = ContainerSidecar
		}
		out = append(out, container{kind, c})
	}
	return out
}

// containers pairs containers by category and name. Their order in the list
// is not compared here; see initOrder.
func (c *comparer) containers(ref, tgt *corev1.PodSpec) {
	match(containersOf(ref), containersOf(tgt), func(x *container) string { return x.spec.Name },
		func(name string, r, t []*container) {
			var refLeft, tgtLeft []*container
			for _, kind := range []ContainerType{ContainerRegular, ContainerInit, ContainerSidecar} {
				rk, tk := ofType(r, kind), ofType(t, kind)
				at := Location{ContainerType: kind, Container: name}
				switch {
				case len(rk) > 1 || len(tk) > 1:
					c.unavailable(FieldContainerPresence, at, ReasonDuplicateIdentity)
				case len(rk) == 1 && len(tk) == 1:
					c.same() // container.presence
					c.container(at, rk[0].spec, tk[0].spec)
				default:
					refLeft, tgtLeft = append(refLeft, rk...), append(tgtLeft, tk...)
				}
			}
			if len(refLeft) == 1 && len(tgtLeft) == 1 {
				// One container that moved to another category, not one
				// removed and one added.
				c.differ(FieldContainerType, Location{Container: name},
					declared(string(refLeft[0].kind)), declared(string(tgtLeft[0].kind)))
				return
			}
			for _, x := range refLeft {
				c.presence(FieldContainerPresence, Location{ContainerType: x.kind, Container: name}, true, false)
			}
			for _, x := range tgtLeft {
				c.presence(FieldContainerPresence, Location{ContainerType: x.kind, Container: name}, false, true)
			}
		})
}

func ofType(list []*container, kind ContainerType) []*container {
	for i, x := range list {
		if x.kind != kind {
			// Rare: names are unique in a valid Pod, so a list normally holds
			// one container and needs no copy.
			out := slices.Clone(list[:i])
			for _, x := range list[i:] {
				if x.kind == kind {
					out = append(out, x)
				}
			}
			return out
		}
	}
	return list
}

func (c *comparer) container(at Location, ref, tgt *corev1.Container) {
	c.image(at, ref.Image, tgt.Image)
	c.text(FieldImagePullPolicy, at, string(ref.ImagePullPolicy), string(tgt.ImagePullPolicy))
	if at.ContainerType != ContainerSidecar { // its policy is its category
		optional(c, FieldContainerRestartPolicy, at, ref.RestartPolicy, tgt.RestartPolicy,
			func(p corev1.ContainerRestartPolicy) string { return string(p) })
	}
	c.protected(FieldContainerCommand, at, ref.Command, tgt.Command)
	c.protected(FieldContainerArgs, at, ref.Args, tgt.Args)
	c.resources(at, requestFields, ref.Resources.Requests, tgt.Resources.Requests)
	c.resources(at, limitFields, ref.Resources.Limits, tgt.Resources.Limits)
	c.probe(at, "liveness", ref.LivenessProbe, tgt.LivenessProbe)
	c.probe(at, "readiness", ref.ReadinessProbe, tgt.ReadinessProbe)
	c.probe(at, "startup", ref.StartupProbe, tgt.StartupProbe)
	c.envFrom(at, ref.EnvFrom, tgt.EnvFrom)
	c.env(at, ref.Env, tgt.Env)
	c.mounts(at, ref.VolumeMounts, tgt.VolumeMounts)
}

// initOrder compares the relative order of the init containers and native
// sidecars both sides have, because Kubernetes starts them one after
// another. An added or removed one is a presence difference, not an order
// difference.
func (c *comparer) initOrder(ref, tgt []corev1.Container) {
	refNames, refUnique := containerNames(ref)
	tgtNames, tgtUnique := containerNames(tgt)
	if !refUnique || !tgtUnique {
		return // containers() reports the duplicate
	}
	r, t := commonOrder(refNames, tgtNames)
	switch {
	case len(r) < 2:
	case slices.Equal(r, t):
		c.same()
	default:
		c.differ(FieldPodInitOrder, Location{}, declared(strings.Join(r, ", ")), declared(strings.Join(t, ", ")))
	}
}

func containerNames(list []corev1.Container) (names []string, unique bool) {
	for i := range list {
		if slices.Contains(names, list[i].Name) {
			return nil, false
		}
		names = append(names, list[i].Name)
	}
	return names, true
}

// resourceFields are the field IDs for one resource list.
type resourceFields struct{ cpu, memory, ephemeral, other FieldID }

var (
	requestFields = resourceFields{FieldRequestCPU, FieldRequestMemory, FieldRequestEphemeral, FieldRequestOther}
	limitFields   = resourceFields{FieldLimitCPU, FieldLimitMemory, FieldLimitEphemeral, FieldLimitOther}
)

func (c *comparer) resources(at Location, ids resourceFields, ref, tgt corev1.ResourceList) {
	compare := func(id FieldID, at Location, name corev1.ResourceName) {
		r, inRef := ref[name]
		t, inTgt := tgt[name]
		c.quantity(id, at, r, t, inRef, inTgt)
	}
	compare(ids.cpu, at, corev1.ResourceCPU)
	compare(ids.memory, at, corev1.ResourceMemory)
	compare(ids.ephemeral, at, corev1.ResourceEphemeralStorage)

	var others []corev1.ResourceName
	for _, list := range []corev1.ResourceList{ref, tgt} {
		for name := range list {
			switch name {
			case corev1.ResourceCPU, corev1.ResourceMemory, corev1.ResourceEphemeralStorage:
			default:
				others = append(others, name)
			}
		}
	}
	slices.Sort(others)
	for _, name := range slices.Compact(others) {
		at.Item = string(name)
		compare(ids.other, at, name)
	}
}
