package logsignal

import (
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// maxRequestGroups bounds the kinds of failed request one read keeps.
const maxRequestGroups = 512

type loggedFailure struct {
	o    investigation.Observation
	line int
}

type requestGroup struct {
	latest loggedFailure
	first  int
	count  int
	family *int // kept kinds that differ only by route
}

// requestGroups counts failed requests by kind and keeps the newest records.
type requestGroups struct {
	kinds   map[requestKind]*requestGroup
	family  map[requestKind]*int
	newest  []loggedFailure // at most MaxObservations
	records int
	dropped int // records of kinds no longer kept
}

func (g *requestGroups) add(r loggedFailure) {
	g.records++
	if len(g.newest) == MaxObservations {
		g.newest = slices.Delete(g.newest, 0, 1)
	}
	g.newest = append(g.newest, r)
	kind := requestKindOf(r.o)
	if k := g.kinds[kind]; k != nil {
		k.latest = r
		k.count++
		return
	}
	if len(g.kinds) >= maxRequestGroups {
		g.evict()
	}
	family := kind.family()
	size := g.family[family]
	if size == nil {
		size = new(int)
		g.family[family] = size
	}
	*size++
	g.kinds[kind] = &requestGroup{latest: r, first: r.line, count: 1, family: size}
}

// family is k without the route.
func (k requestKind) family() requestKind {
	k.path, k.method = "", ""
	return k
}

func newRequestGroups() *requestGroups {
	return &requestGroups{kinds: map[requestKind]*requestGroup{}, family: map[requestKind]*int{}}
}

// evict drops the kind reported least recently among the requests that
// differ from most others only by their route.
func (g *requestGroups) evict() {
	var worst requestKind
	crowd, last := 0, 0
	for k, group := range g.kinds {
		if n := *group.family; n > crowd || n == crowd && group.latest.line < last {
			worst, crowd, last = k, n, group.latest.line
		}
	}
	if family := g.kinds[worst].family; *family > 1 {
		*family--
	} else {
		delete(g.family, worst.family())
	}
	g.dropped += g.kinds[worst].count
	delete(g.kinds, worst)
}

// candidates are the newest records and the latest of each kind, in order.
func (g *requestGroups) candidates() []loggedFailure {
	out := slices.Clone(g.newest)
	for _, k := range g.kinds {
		if len(g.newest) == 0 || k.latest.line < g.newest[0].line {
			out = append(out, k.latest)
		}
	}
	slices.SortFunc(out, func(a, b loggedFailure) int { return a.line - b.line })
	return out
}
