// Command runner compares the laboratory's live namespaces with pkg/compare
// and checks the results against the independently written expectations in
// ../expected. It only reads from the clusters.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

func main() {
	kubeconfig := flag.String("kubeconfig", "", "laboratory kubeconfig")
	expected := flag.String("expected", "examples/compare-lab/expected", "expected results directory")
	profile := flag.String("profile", "smoke", "smoke, regional or full")
	timeout := flag.Duration("timeout", 90*time.Second, "limit for each cluster to become current")
	flag.Parse()
	if err := run(context.Background(), *kubeconfig, *expected, *profile, *timeout, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, kubeconfig, expected, profile string, timeout time.Duration, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	comparisons, err := loadComparisons(expected, profile)
	if err != nil {
		return err
	}
	if len(comparisons) == 0 {
		return fmt.Errorf("no comparisons for profile %q", profile)
	}
	canaries, err := loadCanaries(expected)
	if err != nil {
		return err
	}

	// Everything printed is kept, so that it can be searched for canaries.
	var report bytes.Buffer
	log := io.MultiWriter(out, &report)

	snapshots := map[string]*clusterstate.ClusterSnapshot{}
	for _, c := range comparisons {
		for _, side := range []string{c.Reference, c.Target} {
			cluster, _, _ := strings.Cut(side, "/")
			if snapshots[cluster] != nil {
				continue
			}
			client, err := connect(kubeconfig, cluster)
			if err != nil {
				return err
			}
			started := time.Now()
			snapshot, runtime, err := synchronize(ctx, cluster, client, timeout)
			if err != nil {
				return err
			}
			defer runtime.Stop()
			snapshots[cluster] = snapshot
			fmt.Fprintf(log, "%s: compared kinds current after %s\n", cluster, time.Since(started).Round(time.Millisecond))
		}
	}

	failures := 0
	var serialized bytes.Buffer
	for _, c := range comparisons {
		n, err := compareOne(c, expected, snapshots, log, &serialized)
		if err != nil {
			return fmt.Errorf("%s: %w", c.ID, err)
		}
		failures += n
	}
	if profile == "full" {
		failures += checkDigests(snapshots, log)
	}
	failures += checkCanaries(canaries, snapshots, report.Bytes(), serialized.Bytes(), log)
	if failures > 0 {
		return fmt.Errorf("%d checks failed", failures)
	}
	fmt.Fprintf(log, "all %d comparisons match the expected results\n", len(comparisons))
	return nil
}

func request(c comparison, snapshots map[string]*clusterstate.ClusterSnapshot) compare.Request {
	side := func(at string) compare.Side {
		cluster, namespace, _ := strings.Cut(at, "/")
		return compare.Side{Cluster: cluster, Namespace: namespace, Snapshot: snapshots[cluster]}
	}
	return compare.Request{Reference: side(c.Reference), Target: side(c.Target)}
}

func compareOne(c comparison, dir string, snapshots map[string]*clusterstate.ClusterSnapshot, log io.Writer, serialized *bytes.Buffer) (int, error) {
	rows, err := loadRows(dir, c.Rows)
	if err != nil {
		return 0, err
	}
	req := request(c, snapshots)
	started := time.Now()
	result, err := compare.Compare(req)
	elapsed := time.Since(started)
	if err != nil {
		return 0, err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return 0, err
	}
	serialized.Write(encoded)
	problems := check(c, rows, result)
	again, err := compare.Compare(req)
	if err != nil {
		return 0, err
	}
	if repeated, err := json.Marshal(again); err != nil || !bytes.Equal(encoded, repeated) {
		problems = append(problems, errors.New("a repeated comparison gave another result").Error())
	}

	s := result.Summary
	verdict := "PASS"
	if len(problems) > 0 {
		verdict = "FAIL"
	}
	fmt.Fprintf(log, "%s %-8s %s -> %s: rows=%d match=%d different=%d incomplete=%d reference-only=%d target-only=%d ambiguous=%d not-comparable=%d (%s, %d bytes of JSON)\n",
		verdict, c.ID, c.Reference, c.Target, s.Total, s.Match, s.Different, s.Incomplete, s.ReferenceOnly, s.TargetOnly,
		s.Ambiguous, s.NotComparable, elapsed.Round(time.Microsecond), len(encoded))
	for _, p := range problems {
		fmt.Fprintln(log, "     ", p)
	}
	return len(problems), nil
}

// checkDigests observes what the engine does not compare yet: one declared
// image reference that runs different content in two clusters.
func checkDigests(snapshots map[string]*clusterstate.ClusterSnapshot, log io.Writer) int {
	digest := func(cluster string) string {
		snapshot := snapshots[cluster]
		if snapshot == nil {
			return ""
		}
		for _, pod := range snapshot.Resources().Pods {
			if pod.Namespace != "lab-runtime" || pod.Labels["app"] != "image-digest-demo" {
				continue
			}
			for _, status := range pod.Status.ContainerStatuses {
				return status.ImageID
			}
		}
		return ""
	}
	east, central := digest("opscart-prod-east"), digest("opscart-prod-central")
	fmt.Fprintf(log, "image-digest-demo runs %s in prod-east and %s in prod-central\n", east, central)
	if east == "" || central == "" || east == central {
		fmt.Fprintln(log, "FAIL RT03: the two clusters do not run different image content")
		return 1
	}
	return 0
}

// checkCanaries looks for protected values in everything the run produced. It
// reports a canary's position in expected/canaries.txt, never its text.
func checkCanaries(canaries []string, snapshots map[string]*clusterstate.ClusterSnapshot, report, results []byte, log io.Writer) int {
	// Without the literals in the compared objects, finding none in the
	// results would prove nothing.
	var observed []byte
	for _, snapshot := range snapshots {
		data, err := json.Marshal(snapshot.Resources().Deployments)
		if err != nil {
			return 1
		}
		observed = append(observed, data...)
	}
	inObjects := 0
	var leaked []int
	for i, canary := range canaries {
		if bytes.Contains(observed, []byte(canary)) {
			inObjects++
		}
		if bytes.Contains(report, []byte(canary)) || bytes.Contains(results, []byte(canary)) {
			leaked = append(leaked, i+1)
		}
	}
	fmt.Fprintf(log, "protected values: %d canaries searched, %d present in compared objects, %d found in results or report\n",
		len(canaries), inObjects, len(leaked))
	if len(leaked) > 0 || inObjects == 0 || !slices.ContainsFunc(canaries, func(c string) bool { return c != "" }) {
		fmt.Fprintf(log, "FAIL protected values: leaked canary lines %v\n", leaked)
		return 1
	}
	return 0
}
