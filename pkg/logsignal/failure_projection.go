package logsignal

import (
	"cmp"
	"maps"
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// What is handed on from the evidence a read kept. The limits here are for
// presentation: whatever they leave out stays in Evidence and is counted.

const strongestShown = 3 // failures shown for their weight before any other

// choose picks at most MaxFailures candidates, in line order: the cited ones,
// then as project does. A warning kept beside an error that explains the run is
// presented only when it is cited.
func (e *Examination) choose(cited []int) []int {
	kept := e.x.kept
	limit := MaxFailures
	var out []int
	for _, i := range cited {
		if i >= len(kept) {
			out, limit = append(out, i), limit-1
		}
	}
	out = append(out, project(kept, cited, limit)...)
	slices.SortStableFunc(out, func(a, b int) int { return e.candidate(a).first - e.candidate(b).first })
	return out
}

func (e *Examination) candidate(i int) failure {
	if i < len(e.x.kept) {
		return e.x.kept[i]
	}
	return e.x.withheld[i-len(e.x.kept)]
}

// project chooses at most limit failures: the cited ones, the ones of most
// weight, the last one that a success also speaks about, the first and the
// last, then one of each kind, then by weight again.
func project(all []failure, cited []int, limit int) []int {
	order := make([]int, len(all))
	for i := range order {
		order[i] = i
	}
	if len(all) <= limit {
		return order
	}
	classes := make([]failureKind, len(all))
	size := map[failureKind]int{}
	for i, f := range all {
		classes[i] = f.sorted()
		size[classes[i]]++
	}
	weight := func(i int) int {
		f := &all[i]
		known := classes[i].cond != investigation.ConditionNone
		return f.weight()<<4 | flag(!f.continued)<<3 | flag(known && f.count >= repeatedShape)<<2 | flag(known)<<1 | flag(!f.vague)
	}
	// Of equal weight, a rarer kind of failure and then an earlier report.
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Or(cmp.Compare(weight(b), weight(a)), cmp.Compare(size[classes[a]], size[classes[b]]))
	})
	chosen := map[int]bool{}
	take := func(i int) {
		if len(chosen) < limit {
			chosen[i] = true
		}
	}
	for _, i := range cited {
		if i < len(all) {
			take(i)
		}
	}
	for _, i := range order[:min(strongestShown, limit)] {
		take(i)
	}
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].contested {
			take(i)
			break
		}
	}
	take(0)
	take(len(all) - 1)
	shown := map[failureKind]bool{}
	for i := range chosen {
		shown[classes[i]] = true
	}
	for _, i := range order {
		if !shown[classes[i]] {
			shown[classes[i]] = true
			take(i)
		}
	}
	for _, i := range order {
		take(i)
	}
	return slices.Sorted(maps.Keys(chosen))
}

// requestKind is what makes failed requests the same: everything their
// observations state.
type requestKind struct {
	status                              int
	operation, dependency, method, path string
	outbound                            bool
	expiry                              investigation.Expiry
}

func requestKindOf(o investigation.Observation) requestKind {
	d := o.Detail
	return requestKind{o.Status, d.Operation, d.Dependency, d.Method, d.Path, d.Outbound, d.Expiry}
}

// Bound keeps at most keep observations, in their order. The cited ones, by ID,
// stay before any other. Then come failures that stood, probe requests
// and the latest request each request rule reads, the latest of each kind of
// request, and the newest of what is left: a request that repeats never
// displaces a failure or another request.
func Bound(obs []investigation.Observation, cited []string, keep int) []investigation.Observation {
	if len(obs) <= keep {
		return obs
	}
	if keep <= 0 {
		return nil
	}
	order := make([]int, len(obs))
	tier := make([]int, len(obs))
	kinds := map[requestKind]bool{}
	token, route := false, false
	for i := len(obs) - 1; i >= 0; i-- {
		o := obs[i]
		order[len(obs)-1-i], tier[i] = i, 3
		failure := o.Detail.Failure
		switch {
		case slices.Contains(cited, o.ID):
			tier[i] = 0
		case o.Code == investigation.CodeApplicationFailure:
			if failure.Disposition == investigation.DispositionNone && failure.Phase != investigation.PhaseShutdown {
				tier[i] = 1
			}
		case o.Code == investigation.CodeProbeRequestLogged:
			tier[i] = 1
		case o.Code == investigation.CodeRequestFailed:
			isToken := o.Detail.Operation == TokenOperation && o.Status == 401
			isRoute := o.Detail.Outbound && o.Detail.Dependency != "" && (o.Status == 404 || o.Status == 405 || o.Status == 410)
			kind := requestKindOf(o)
			switch {
			case isToken && !token, isRoute && !route:
				tier[i] = 1
			case !kinds[kind]:
				tier[i] = 2
			}
			token, route, kinds[kind] = token || isToken, route || isRoute, true
		}
	}
	slices.SortStableFunc(order, func(a, b int) int {
		if tier[a] == 0 && tier[b] == 0 {
			return a - b // the first of the cited ones
		}
		return tier[a] - tier[b]
	})
	order = order[:keep]
	slices.Sort(order)
	out := make([]investigation.Observation, keep)
	for i, at := range order {
		out[i] = obs[at]
	}
	return out
}
