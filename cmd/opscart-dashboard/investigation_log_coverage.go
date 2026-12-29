package main

import (
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// logCoverage is what the reads of one analysis covered of the log that
// Kubernetes retains for the run. It holds counts, times and codes, never
// content. Complete says that every available record was read: neither it nor
// a time gap says whether older records were rotated away or never written.
type logCoverage struct {
	Requests int              `json:"requests"`
	Bytes    int64            `json:"bytes"`
	Retried  bool             `json:"retried,omitempty"`
	Identity runIdentityCheck `json:"identity,omitempty"`
	Complete bool             `json:"complete_available_log"`
	Gap      string           `json:"gap,omitempty"`
	Tail     string           `json:"tail,omitempty"`     // the last tail read; empty when none was needed
	TailCut  bool             `json:"tail_cut,omitempty"` // the 5,000 line tail reached its byte limit
	// NewestRead: the newest lines were read on their own; NewestCut: that
	// read reached its byte limit too.
	NewestRead bool `json:"newest_read,omitempty"`
	NewestCut  bool `json:"newest_cut,omitempty"`
	// NewestUnverified: nothing shows that the log's last record was read.
	NewestUnverified bool       `json:"newest_unverified,omitempty"`
	FirstAt          *time.Time `json:"first_at,omitempty"`
	LastAt           *time.Time `json:"last_at,omitempty"`
	// StartupMissing is the seconds between the run's start and the first
	// available record, when that is long enough to mention.
	StartupMissing int64 `json:"startup_missing_seconds,omitempty"`
	// Unranked counts failures reported before an unread interval that a more
	// recent failure takes precedence over; EarlierLeads says that the
	// leading failure itself comes from before one.
	Unranked     int  `json:"unranked_earlier_failures,omitempty"`
	EarlierLeads bool `json:"earlier_failure_leads,omitempty"`
	// Oversized counts available records that were skipped because they are
	// longer than logsignal.MaxRecord, and Examined is then how many were read.
	Oversized int `json:"oversized_records,omitempty"`
	Examined  int `json:"examined_records,omitempty"`
}

const (
	gapNone       = "none"
	gapUnexamined = "unexamined" // two segments that share no record
	gapUncertain  = "uncertain"  // two segments whose overlap is ambiguous

	tailRead    = "read"
	tailFailed  = "failed"
	tailNotRead = "not_read" // the request budget was spent

	startupMissingAfter = 5 * time.Minute
)

// date records the first and last kubelet times read, and how long after
// the run's start the available log begins.
func (c *logCoverage) date(segments []logSegment, started time.Time) {
	first, _ := segments[0].times()
	_, last := segments[len(segments)-1].times()
	if !first.IsZero() {
		c.FirstAt = &first
		if late := first.Sub(started); !started.IsZero() && late >= startupMissingAfter {
			c.StartupMissing = int64(late.Seconds())
		}
	}
	if !last.IsZero() {
		c.LastAt = &last
	}
}

// notes state the coverage for the operator, most limiting last. Several
// facts can hold at once.
func (c logCoverage) notes() []string {
	switch c.Identity {
	case identityChanged, identityReplaced:
		return []string{"The selected run changed during collection. Its logs were discarded."}
	case identityUnknown:
		return []string{"The selected run could not be confirmed after collection. Its logs were discarded."}
	case identityVerified:
	default:
		return nil // the read itself failed; the log notice says why
	}
	var out []string
	add := func(when bool, text string) {
		if when {
			out = append(out, text)
		}
	}
	add(c.Complete, "Complete available log captured.")
	add(c.Retried, "The container changed state during the first read, so that read was discarded and the same run was read again.")
	switch {
	case c.Tail == tailFailed && c.TailCut, c.Tail == tailRead && c.TailCut && !c.NewestRead:
		add(true, "Recent records may be missing because the byte limit was reached and the newest lines could not be read.")
	case c.Tail == tailFailed, c.Tail == tailNotRead:
		add(true, "Only the beginning was analyzed. The recent tail could not be read.")
	case c.Gap == gapUnexamined && c.NewestRead:
		add(true, "Beginning, part of the recent tail and the newest lines analyzed. Intermediate records were not examined.")
	case c.Gap == gapUnexamined:
		add(true, "Beginning and recent tail analyzed. Intermediate records were not examined.")
	case c.Gap == gapUncertain:
		add(true, "Beginning and recent tail analyzed. How they join could not be established, so records between them may be missing or counted twice.")
	}
	add(c.Oversized > 0, c.oversizedNote())
	add(c.NewestCut, "Recent records may be missing because the byte limit was reached.")
	add(c.NewestUnverified && c.Tail == tailRead && !c.TailCut, "The last record has no line ending, so it may be incomplete.")
	add(c.NewestUnverified && c.NewestRead && !c.NewestCut, "The last record has no line ending, so it may be incomplete.")
	add(c.StartupMissing > 0, "Startup evidence unavailable. The earliest available record is "+spanText(c.StartupMissing)+" after the run began.")
	add(c.EarlierLeads, "The reported failure was logged before records that were not examined, so it is not shown to have lasted or to have ended the run.")
	add(c.Unranked > 0, countNoun(c.Unranked, "failure", "failures")+" reported before the unexamined records "+
		map[bool]string{true: "is", false: "are"}[c.Unranked == 1]+" not related to the recent one.")
	return out
}

// skip records the oversized records among the ones read. The log is then not
// completely analyzed, however much of it was captured.
func (c *logCoverage) skip(oversized, examined int) {
	if oversized > 0 {
		c.Oversized, c.Examined, c.Complete = oversized, examined, false
	}
}

func (c logCoverage) oversizedNote() string {
	limit := strconv.Itoa(logsignal.MaxRecord>>10) + " KiB"
	note := "One log record exceeded " + limit + " and was skipped."
	if c.Oversized > 1 {
		note = groupDigits(c.Oversized) + " log records exceeded " + limit + " and were skipped."
	}
	if c.Gap == gapUncertain {
		note += " The count may include the same record twice."
	}
	if c.Examined == 0 {
		return note + " No other record was available to analyze, so the log says nothing about the application's health."
	}
	return note + " Other available records were analyzed."
}

func spanText(seconds int64) string {
	switch d := time.Duration(seconds) * time.Second; {
	case d >= 48*time.Hour:
		return countNoun(int(d.Hours()/24), "day", "days")
	case d >= 2*time.Hour:
		return countNoun(int(d.Hours()), "hour", "hours")
	default:
		return countNoun(int(d.Minutes()), "minute", "minutes")
	}
}

// neverRan reports that the container's status shows no execution at all:
// neither a run now nor a trace of an earlier one.
func neverRan(status *corev1.ContainerStatus) bool {
	return status == nil || status.RestartCount == 0 && status.State.Running == nil && status.State.Terminated == nil &&
		status.LastTerminationState.Terminated == nil
}
