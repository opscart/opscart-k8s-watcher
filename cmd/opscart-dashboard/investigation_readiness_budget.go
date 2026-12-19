package main

import (
	"errors"
	"net/http"
	"sync"
	"time"
)

// readinessLimits are the ceilings of one explicit readiness investigation.
// A logical step is one planner pass or one collection. A physical request
// is one attempt on the wire to the Kubernetes API, so client-side retries
// count separately. verifyReserve is time kept back from the read for the
// post-read live verification.
type readinessLimits struct {
	steps         int
	requests      int
	bytes         int64
	total         time.Duration
	verifyReserve time.Duration
}

var defaultReadinessLimits = readinessLimits{steps: 3, requests: 8, bytes: 256 << 10,
	total: 10 * time.Second, verifyReserve: 2 * time.Second}

// errReadinessBudget refuses a physical request beyond the invocation's
// ceiling. It is not a retryable transport error, so client-go returns it
// instead of retrying.
var errReadinessBudget = errors.New("readiness: request budget exhausted")

// readinessUsage is what one invocation consumed.
type readinessUsage struct {
	Steps    int   `json:"steps"`
	Requests int   `json:"requests"`
	LogBytes int64 `json:"log_bytes"`
}

// readinessBudget belongs to one invocation and is never reset. Requests can
// be held back for a later phase: the post-read verification is reserved
// before the pre-read verification starts, so retries before the read can
// never consume it. The mutex covers transports that send concurrently.
type readinessBudget struct {
	mu      sync.Mutex
	limits  readinessLimits
	used    readinessUsage
	held    int
	refused bool
}

func newReadinessBudget(limits readinessLimits) *readinessBudget {
	return &readinessBudget{limits: limits}
}

func (b *readinessBudget) stepsLeft() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits.steps - b.used.Steps
}

// step charges one logical step, if one is left.
func (b *readinessBudget) step() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used.Steps >= b.limits.steps {
		return false
	}
	b.used.Steps++
	return true
}

// available is the number of physical requests not used or held.
func (b *readinessBudget) available() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits.requests - b.used.Requests - b.held
}

// attempt charges one physical request. It must be called before every wire
// attempt, retries included. A refusal is remembered so that the caller can
// fail closed even if a reader swallows the error.
func (b *readinessBudget) attempt() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used.Requests >= b.limits.requests-b.held {
		b.refused = true
		return errReadinessBudget
	}
	b.used.Requests++
	return nil
}

func (b *readinessBudget) hold(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held = n
}

func (b *readinessBudget) release() { b.hold(0) }

func (b *readinessBudget) wasRefused() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.refused
}

func (b *readinessBudget) bytesLeft() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limits.bytes - b.used.LogBytes
}

// chargeBytes records log bytes a reader returned. It refuses a count that
// is negative or exceeds the remaining allowance.
func (b *readinessBudget) chargeBytes(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n < 0 || n > b.limits.bytes-b.used.LogBytes {
		return false
	}
	b.used.LogBytes += n
	return true
}

func (b *readinessBudget) usage() readinessUsage {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// wrap puts the budget at the transport boundary. A production reader must
// install it with rest.Config.WrapTransport on the one client it uses for
// verification and the read, so that every round trip client-go makes,
// including its own retries, is charged before it reaches the wire.
func (b *readinessBudget) wrap(rt http.RoundTripper) http.RoundTripper {
	return &budgetTransport{base: rt, budget: b}
}

type budgetTransport struct {
	base   http.RoundTripper
	budget *readinessBudget
}

func (t *budgetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.budget.attempt(); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(req)
}
