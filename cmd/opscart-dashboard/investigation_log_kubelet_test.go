package main

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
)

const runtimeFragment = 16 << 10

// serveLog answers a log request as the kubelet does (measured on Kubernetes
// 1.35 with cri-dockerd, docs/Log-Collection.md): a tail counts the 16 KiB
// fragments the runtime stores, and the byte limit applies forward from
// where the tail starts, so it cuts the newest lines.
func serveLog(log []byte, o *corev1.PodLogOptions) []byte {
	if o.TailLines != nil {
		want, end := int(*o.TailLines), len(log)
		for want > 0 && end > 0 {
			begin := bytes.LastIndexByte(log[:end-1], '\n') + 1
			stamp, content, _ := bytes.Cut(log[begin:end], []byte(" "))
			n := max(1, (len(content)-1+runtimeFragment-1)/runtimeFragment)
			if n > want {
				rest := content[(n-want)*runtimeFragment:]
				log = bytes.Join([][]byte{stamp, []byte(" "), rest, log[end:]}, nil)
				end = 0
				break
			}
			want, end = want-n, begin
		}
		log = log[end:]
	}
	if o.LimitBytes != nil {
		log = log[:min(len(log), int(*o.LimitBytes))]
	}
	return bytes.Clone(log)
}

// recordsOf is log with its last record ended, as the runtime writes every one.
func recordsOf(log string) []byte {
	if log != "" && !strings.HasSuffix(log, "\n") {
		log += "\n"
	}
	return []byte(log)
}

func logServer(log func() []byte, seen func(*corev1.PodLogOptions)) podLogReaderFunc {
	return func(_ context.Context, _ kubernetes.Interface, _, _ string, o *corev1.PodLogOptions) ([]byte, error) {
		if seen != nil {
			seen(o)
		}
		return serveLog(log(), o), nil
	}
}

// singleWindow lets the DI-06A replay (diagnostic_replay_test.go) keep its
// fixed windows and request count: one analysis makes one request to next,
// as it did then, and the collector is served that window as the whole
// available log. Reads of the AI evidence path pass through unchanged.
func singleWindow(next podLogReaderFunc) podLogReaderFunc {
	var window []byte
	return func(ctx context.Context, c kubernetes.Interface, ns, name string, o *corev1.PodLogOptions) ([]byte, error) {
		tail := o.DeepCopy()
		switch {
		case o.TailLines == nil:
			tail.TailLines, tail.LimitBytes = int64Pointer(investigationLogTailLines), int64Pointer(investigationLogMaxBytes)
			b, err := next(ctx, c, ns, name, tail)
			if err != nil {
				return nil, err
			}
			window = b
		case *o.TailLines != logTailLines:
			return next(ctx, c, ns, name, o)
		}
		return serveLog(window, o), nil
	}
}

// kubeletLog writes records one millisecond apart.
type kubeletLog struct {
	bytes.Buffer
	n  int
	at time.Time
}

func (l *kubeletLog) add(records ...string) {
	for _, r := range records {
		l.WriteString(l.at.Add(time.Duration(l.n)*time.Millisecond).Format("2006-01-02T15:04:05.000000000Z") + " " + r + "\n")
		l.n++
	}
}

// fill adds n ordinary records of the given size.
func (l *kubeletLog) fill(n, size int) {
	for range n {
		r := "INFO batch item " + strconv.Itoa(l.n) + " stored "
		l.add(r + strings.Repeat("x", max(0, size-len(r))))
	}
}
