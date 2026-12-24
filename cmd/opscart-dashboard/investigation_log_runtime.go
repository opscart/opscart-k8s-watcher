package main

import (
	"bytes"
	"context"
	"errors"
	"regexp"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
)

// The kubelet starts a log response before it asks the container runtime
// for the log. When the runtime then fails, for example because the
// container's log was already removed, the kubelet can no longer change the
// status and writes its error text as the body of a successful response:
//
//	unable to retrieve container logs for docker://<container id>
//
// That text is not application output. Every read here asks for
// timestamps, and the kubelet prefixes each line the container wrote with
// one, so a body that is exactly this one unstamped line is the kubelet's
// error. Anything else, however similar, is returned as log content: an
// application line that mentions the same words carries a timestamp.

// kubeletLogFailure is the kubelet's error text, whole, as one unstamped line.
var kubeletLogFailure = regexp.MustCompile(`^unable to retrieve container logs for ([a-z][a-z0-9+.-]*://[0-9a-f]{12,128})$`)

// errKubeletLogUnavailable is a log read the kubelet answered with its own
// error. ContainerID is the execution the kubelet named; it is compared,
// never shown.
type errKubeletLogUnavailable struct{ ContainerID string }

func (e *errKubeletLogUnavailable) Error() string {
	return "the kubelet could not retrieve the container log"
}

// readContainerLog performs one log read through the dashboard's reader and
// turns a kubelet error delivered as content into an error.
func (srv *server) readContainerLog(ctx context.Context, client kubernetes.Interface, namespace, pod string,
	opts *corev1.PodLogOptions) ([]byte, error) {
	data, err := srv.podLogReader(ctx, client, namespace, pod, opts)
	if err != nil {
		return nil, err
	}
	if id, ok := kubeletRetrievalFailure(data, opts.Timestamps); ok {
		return nil, &errKubeletLogUnavailable{ContainerID: id}
	}
	return data, nil
}

// kubeletRetrievalFailure reports a body that is exactly the kubelet's
// retrieval error, and the container it names. Only a timestamped read can
// tell it from application output.
func kubeletRetrievalFailure(data []byte, timestamped bool) (string, bool) {
	if !timestamped || len(data) > 512 {
		return "", false
	}
	line := bytes.TrimSuffix(data, []byte("\n"))
	m := kubeletLogFailure.FindSubmatch(line)
	if m == nil {
		return "", false
	}
	return string(m[1]), true
}

// kubeletLogUnavailable reports a kubelet retrieval error, and whether it
// names the execution the read was for. A mismatch is a failed read whose
// cause is not established.
func kubeletLogUnavailable(err error, containerID string) (unavailable, attributed bool) {
	var k *errKubeletLogUnavailable
	if !errors.As(err, &k) {
		return false, false
	}
	return true, containerID != "" && k.ContainerID == containerID
}
