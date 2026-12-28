package investigation

import "slices"

// Which reports of one read tell of the same failure. Only identities decide:
// neither a shared word nor the place in the log joins or separates two.

// independent keeps one candidate for each failure, the one that says the most
// of it, so that a failure logged twice is not two that compete. Reports are
// joined over others, as the links of one chain are, but one that says too
// little to be told from either of two does not make them one: those that
// conflict are kept apart, whatever order they come in.
func independent(all []FailureCandidate, from []int) []int {
	var out []int
	for _, joined := range joinedReports(all, from) {
		var kept []int
		for _, i := range joined {
			if !slices.ContainsFunc(kept, func(j int) bool { return !conflicting(&all[i], &all[j]) }) {
				kept = append(kept, i)
			}
		}
		out = append(out, kept...)
	}
	slices.Sort(out)
	return out
}

// joinedReports are the candidates that relations join, directly or over
// others, the one that says the most first.
func joinedReports(all []FailureCandidate, from []int) [][]int {
	left := slices.Clone(from)
	slices.SortStableFunc(left, func(i, j int) int { return all[j].detail() - all[i].detail() })
	var out [][]int
	for len(left) > 0 {
		joined := left[:1:1]
		left = left[1:]
		for n := 0; n < len(joined); n++ {
			left = slices.DeleteFunc(left, func(i int) bool {
				if !related(&all[i], &all[joined[n]]) {
					return false
				}
				joined = append(joined, i)
				return true
			})
		}
		out = append(out, joined)
	}
	return out
}

// detail counts what a report says of its failure.
func (c FailureCandidate) detail() int {
	n := 0
	for _, says := range []bool{c.Uncaught, c.Exception != "", c.Condition != ConditionNone, c.Operation > 1, c.Dependency > 1, c.Code != "", c.Outer != "",
		c.Port != 0, c.Scope > 1, c.Work > 1} {
		if says {
			n++
		}
	}
	return n
}

// related reports two reports of one failure: one is part of the other's
// exception chain, both state one message of one exception, both concern the
// same operation of the same dependency, or one only repeats the error code the
// other explains. A code or type that both state for themselves relates
// nothing, and neither does any of these when the two name different peers.
func related(a, b *FailureCandidate) bool {
	if differ(a.Dependency, b.Dependency) || a.Port != 0 && b.Port != 0 && a.Port != b.Port {
		return false
	}
	if a.raised(b) || b.raised(a) {
		return true
	}
	if differ(a.Work, b.Work) {
		return false
	}
	if a.Exception != "" && a.Exception == b.Exception && a.Statement > 1 && a.Statement == b.Statement ||
		a.Code != "" && a.Code == b.Code && a.Restates != b.Restates {
		return true
	}
	if differ(a.Scope, b.Scope) || !compatible(a.Condition, b.Condition) {
		return false
	}
	return a.chained(b) && b.Statement <= 1 || b.chained(a) && a.Statement <= 1 ||
		a.Dependency > 1 && a.Operation > 1 && a.Dependency == b.Dependency && a.Operation == b.Operation
}

// chained reports that c was raised from or through an exception of b's type.
// Many failures share a type, so by itself it relates only a report that has no
// message to compare.
func (c *FailureCandidate) chained(b *FailureCandidate) bool {
	return b.Exception != "" && (c.Outer == b.Exception || c.Inner == b.Exception)
}

// raised reports that b is a link of c's chain, by its type and message.
func (c *FailureCandidate) raised(b *FailureCandidate) bool {
	return c.chained(b) && b.Statement > 1 && slices.Contains(c.Chain, b.Statement)
}

// conflicting reports two reports that name different things or states, and are
// not links of one chain.
func conflicting(a, b *FailureCandidate) bool {
	return !related(a, b) && (differ(a.Dependency, b.Dependency) || a.Port != 0 && b.Port != 0 && a.Port != b.Port || differ(a.Work, b.Work) ||
		differ(a.Scope, b.Scope) || !compatible(a.Condition, b.Condition))
}

// differ reports two tokens that both name something, and not the same.
func differ(a, b uint32) bool { return a > 1 && b > 1 && a != b }

// compatible reports conditions that one state of a dependency can cause: it is
// refused, times out and is unavailable while it is down. One that answers and
// rejects is in another state.
func compatible(a, b Condition) bool {
	down := func(c Condition) bool {
		return c == ConditionRefused || c == ConditionTimedOut || c == ConditionUnavailable
	}
	return a == b || a == ConditionNone || b == ConditionNone || down(a) && down(b)
}
