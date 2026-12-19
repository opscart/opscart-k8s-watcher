package analyzer

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// This file evaluates a Pod's required node affinity the way the scheduler's
// NodeAffinity filter does (k8s.io/component-helpers nodeaffinity): each
// matchExpression becomes a labels.Requirement, expressions within a term are
// ANDed, terms are ORed, and a term with no expressions matches nothing.
// labels.Requirement gives NotIn its Kubernetes meaning: a node without the
// label matches.
//
// Only In, NotIn and Exists are modeled. DoesNotExist, Gt, Lt and
// matchFields are reported as unsupported, and so is an expression that
// labels.NewRequirement rejects: the scheduler would silently skip such a
// term, which this simulator does not model.

// nodeOptimizationNodeAffinity is a compiled required node affinity. A nil
// value means the Pod has none and every node matches.
type nodeOptimizationNodeAffinity struct {
	terms [][]labels.Requirement
}

// compileRequiredNodeAffinity compiles pod's required node affinity once, so
// matching does not rebuild requirements for every (Pod, node) pair.
func compileRequiredNodeAffinity(pod corev1.Pod) (*nodeOptimizationNodeAffinity, string) {
	if !hasRequiredNodeAffinity(pod) {
		return nil, ""
	}
	required := pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution
	affinity := &nodeOptimizationNodeAffinity{terms: make([][]labels.Requirement, 0, len(required.NodeSelectorTerms))}
	for _, term := range required.NodeSelectorTerms {
		if len(term.MatchFields) > 0 {
			return nil, "required node affinity matchFields are not modeled yet"
		}
		requirements := make([]labels.Requirement, 0, len(term.MatchExpressions))
		for _, expression := range term.MatchExpressions {
			switch expression.Operator {
			case corev1.NodeSelectorOpIn, corev1.NodeSelectorOpNotIn, corev1.NodeSelectorOpExists:
			default:
				return nil, fmt.Sprintf("required node affinity operator %s is not modeled yet", expression.Operator)
			}
			requirement, reason := nodeSelectorRequirement(expression)
			if reason != "" {
				return nil, "required node affinity expression is invalid: " + boundedConstraintText(reason)
			}
			requirements = append(requirements, *requirement)
		}
		affinity.terms = append(affinity.terms, requirements)
	}
	return affinity, ""
}

func requiredNodeAffinityUnsupportedReason(pod corev1.Pod) string {
	_, reason := compileRequiredNodeAffinity(pod)
	return reason
}

// matches reports whether a node with nodeLabels satisfies the affinity.
func (affinity *nodeOptimizationNodeAffinity) matches(nodeLabels map[string]string) bool {
	if affinity == nil {
		return true
	}
	set := labels.Set(nodeLabels)
	for _, term := range affinity.terms {
		if len(term) == 0 {
			continue
		}
		matched := true
		for i := range term {
			if !term[i].Matches(set) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}
