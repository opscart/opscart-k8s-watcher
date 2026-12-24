package logsignal

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"time"
)

// MaxLine is the longest line, newline included, that is classified. A
// longer line is omitted, never classified by a prefix.
const MaxLine = 16 << 10

// TokenScan is the result of ScanTokens. Omitted counts records that might
// be token failures but could not be classified safely, malformed or cut
// lines and evicted signals: coverage is partial whenever it is not zero.
type TokenScan struct {
	Signals []TokenFailure
	Omitted int
	Bytes   int64
	Err     error // a read error other than the end of the bounded stream
}

// ScanTokens reads r to its end and keeps at most max token failures. Every
// line must start with the kubelet timestamp; a line without a valid one is
// malformed and omitted, so no signal carries an invented time. Memory is
// bounded by the line buffer and max, whatever the stream's length. When the
// cap is reached the newest records at or before cutoff are kept (all
// records when cutoff is zero): later records never displace usable
// evidence, and each eviction is counted.
func ScanTokens(r io.Reader, cutoff time.Time, max int) TokenScan {
	var s TokenScan
	br := bufio.NewReaderSize(&countReader{r: r, n: &s.Bytes}, MaxLine)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			s.Omitted++ // too long to classify
			if err = discardLine(br); err == nil {
				continue
			}
			line = nil
		}
		if err == nil {
			s.record(line[:len(line)-1], cutoff, max)
			continue
		}
		if len(line) > 0 {
			s.Omitted++ // a partial line: the cap, the stream end or a failure cut it
		}
		if err != io.EOF {
			s.Err = err
		}
		return s
	}
}

func discardLine(br *bufio.Reader) error {
	for {
		_, err := br.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

type countReader struct {
	r io.Reader
	n *int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	*c.n += int64(n)
	return n, err
}

func (s *TokenScan) record(line []byte, cutoff time.Time, max int) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	at, msg, ok := SplitTimestamp(line)
	if !ok {
		s.Omitted++
		return
	}
	signal, v := Token(msg)
	signal.At = at
	switch {
	case v == Signal && len(s.Signals) < max:
		s.Signals = append(s.Signals, signal)
	case v == Signal:
		s.Omitted++
		if max <= 0 || (!cutoff.IsZero() && at.After(cutoff)) {
			return
		}
		oldest := 0
		for i, prior := range s.Signals {
			if !cutoff.IsZero() && prior.At.After(cutoff) {
				s.Signals[i] = signal
				return
			}
			if prior.At.Before(s.Signals[oldest].At) {
				oldest = i
			}
		}
		if at.After(s.Signals[oldest].At) {
			s.Signals[oldest] = signal
		}
	case v != Unrelated:
		s.Omitted++
	}
}
