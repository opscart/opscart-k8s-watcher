package main

import (
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// chooseFailureBlocks keeps at most maxFailureBlocks failures: first the one
// the local engine selects, then the others it cites, then failures it leaves open, then further reports of
// one already kept. Within a rank the first and the latest go before the rest.
// A failure that the log shows recovered or handled is left out. How a process
// ended is kept beside the failures, never in the place of one; alone it is
// all there is to tell. Before records that were not read only the failure the
// engine cites counts: nothing shows what became of the others.
//
// Blocks are in log order, except that those before the selected failure
// follow the rest and say so: what is read first is what the engine selects.
func chooseFailureBlocks(blocks []*openBlock, known logFailures) failureSelection {
	const ranks = 4
	var selection failureSelection
	var ranked [ranks][]*openBlock
	var outcomes []*openBlock
	leads := map[*openBlock]bool{}
	var primary *openBlock
	var considered []*openBlock
	for _, b := range blocks {
		report, located := known.of(b.start, b.end)
		lead := located && report.Standing == logsignal.StandingLead
		if lead || !known.beforeUnread(b.start) {
			considered = append(considered, b)
		}
		switch {
		case located && report.Standing == logsignal.StandingAside:
			selection.Settled++
		case !lead && known.beforeUnread(b.start):
		case b.outcome && !(lead && len(b.causes) > 0):
			outcomes = append(outcomes, b)
		case primary == nil && known.selects(b.start, b.end):
			primary, ranked[0], leads[b] = b, []*openBlock{b}, true
		case lead && !report.Again:
			ranked[1], leads[b] = append(ranked[1], b), true
		case known.leadOnly && !(located && report.Repeated):
			if !lead {
				selection.Isolated++
			}
		case report.Again:
			ranked[3] = append(ranked[3], b)
		default:
			ranked[2] = append(ranked[2], b)
		}
	}
	var kept []*openBlock
	total := 0
	for _, rank := range ranked {
		total += len(rank)
		kept = append(kept, firstAndLatest(rank, maxFailureBlocks-len(kept))...)
	}
	selection.Ambiguous = total > 1
	selection.OmittedBlocks = total - len(kept)
	switch {
	case total > 0:
		if last := lastOutcome(considered, kept); last != nil {
			kept = append(kept, last)
		}
	case len(outcomes) == 0:
	case known.leadOnly || selection.Settled > 0:
		// It would be read as the outcome of a failure that is not shown.
	default:
		kept = firstAndLatest(outcomes, maxFailureBlocks)
		selection.OmittedBlocks = len(outcomes) - len(kept)
	}
	slices.SortStableFunc(kept, func(a, b *openBlock) int { return a.start - b.start })
	first := max(slices.Index(kept, primary), 0)
	for i, b := range slices.Concat(kept[first:], kept[:first]) {
		block := b.compact(leads[b])
		block.Primary, block.Moved = b == primary, i >= len(kept)-first
		selection.Blocks = append(selection.Blocks, block)
	}
	return selection
}

// lastOutcome is the log's last line on how a process ended, unless a kept
// block holds it. It may have ended a report that is left out, such as the
// repeat of one that is kept.
func lastOutcome(blocks, kept []*openBlock) *openBlock {
	for _, b := range slices.Backward(blocks) {
		if b.outcome {
			return b
		}
		n := len(b.causes) - 1
		if n < 0 || !terminationEnd.MatchString(b.causes[n]) {
			continue
		}
		if slices.Contains(kept, b) {
			return nil
		}
		return &openBlock{start: b.causePos[n], end: b.causePos[n], topFrame: []string{""}, header: b.causes[n], outcome: true}
	}
	return nil
}

func firstAndLatest(blocks []*openBlock, n int) []*openBlock {
	switch {
	case n <= 0:
		return nil
	case len(blocks) <= n:
		return blocks
	}
	return append([]*openBlock{blocks[0]}, blocks[len(blocks)-n+1:]...)
}

// outcomeOnly reports a selection that says how the process ended and holds
// no failure of the application.
func (s failureSelection) outcomeOnly() bool {
	return len(s.Blocks) > 0 && !slices.ContainsFunc(s.Blocks, func(b failureBlock) bool { return !b.Outcome })
}

// compact keeps the block's initiating line and its causes: all of them when
// there are few, otherwise the first, the last (nearest the root) and the
// middle one that adds the most.
func (b *openBlock) compact(lead bool) failureBlock {
	lines, positions, after := []string{b.header}, []int{b.start}, []string{b.topFrame[0]}
	if b.pyFrame != "" {
		after[0] = b.pyFrame
	}
	for _, i := range keptCauses(b) {
		lines, positions, after = append(lines, b.causes[i]), append(positions, b.causePos[i]), append(after, b.topFrame[i+1])
	}
	out := failureBlock{Omitted: b.omitted + len(b.causes) - (len(lines) - 1), Positions: positions, After: after,
		Start: b.start, End: b.end, Lead: lead, Outcome: b.outcome}
	for _, line := range lines {
		short, cut := boundLine(line)
		out.Lines = append(out.Lines, short)
		out.Truncated = out.Truncated || cut
	}
	return out
}
