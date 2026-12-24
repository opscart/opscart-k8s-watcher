package main

import (
	"io"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Local classification of one current log read for the readiness executor.
// It runs in the dashboard process with AI disabled or enabled alike and
// sends nothing anywhere. Recognition is logsignal's: a signal is one
// complete record that explicitly reports a failed token acquisition and
// states HTTP 401 itself, its time is the kubelet line time, and expiry is
// set only when the record states it (simulated for a fault drill). Records
// that cannot be classified safely, malformed or cut lines and signals
// beyond readinessMaxSignals are counted as omitted: coverage is partial.
// No text, excerpt, URL or identifier from a record is retained.
const readinessMaxLine = logsignal.MaxLine

type logScan struct {
	signals []logSignal
	omitted int
	bytes   int64
	err     error // a read error other than the end of the bounded stream
}

// classifyLog reads r to its end. Memory is bounded by the line buffer and
// the signal cap, whatever the stream's length.
func classifyLog(r io.Reader) logScan { return classifyLogAt(r, time.Time{}) }

func classifyLogAt(r io.Reader, cutoff time.Time) logScan {
	scan := logsignal.ScanTokens(r, cutoff, readinessMaxSignals)
	s := logScan{omitted: scan.Omitted, bytes: scan.Bytes, err: scan.Err}
	for _, t := range scan.Signals {
		s.signals = append(s.signals, logSignal{kind: investigation.KindTokenFailure,
			lineAt: t.At, status: t.Status, expiry: t.Expiry})
	}
	return s
}
