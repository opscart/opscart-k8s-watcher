package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
)

// countingTransport replaces http.DefaultTransport, which the Azure pricing
// provider's client uses, so no test can reach the network.
type countingTransport struct{ calls atomic.Int64 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	body := `{"Items":[{"armSkuName":"Standard_D8s_v5","armRegionName":"eastus2","serviceName":"Virtual Machines","productName":"Virtual Machines Dsv5 Series","skuName":"D8s v5","meterName":"D8s v5","type":"Consumption","unitOfMeasure":"1 Hour","currencyCode":"USD","retailPrice":0.384}]}`
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func installCountingTransport(t *testing.T) *countingTransport {
	t.Helper()
	original, counter := http.DefaultTransport, &countingTransport{}
	http.DefaultTransport = counter
	t.Cleanup(func() { http.DefaultTransport = original })
	return counter
}

func withPricingSource(t *testing.T, source string) {
	t.Helper()
	original := pricingSource
	pricingSource = source
	t.Cleanup(func() { pricingSource = original })
}

func azureResources() clusterstate.ClusterResources {
	return clusterstate.ClusterResources{
		Nodes: []*corev1.Node{pricedCostNode("n1", 8, 32), pricedCostNode("n2", 8, 32)},
		Pods:  []*corev1.Pod{costWorkloadPod("a", "apps", "n1", 500, 1), costWorkloadPod("b", "apps", "n2", 500, 1)},
	}
}

// analysisFor builds a dashboard state through the production constructor so
// the configured pricing mode is applied exactly as it is at startup.
func analysisFor(t *testing.T) (*dashboardState, *models.CloudCostReport) {
	t.Helper()
	srv := newServer([]string{"azure"}, &store.NullStore{}, 90, false)
	state := srv.getState("azure")
	report, _ := buildCostAnalysis(state.costAnalyzer, "azure", azureResources())
	return state, report
}

func TestDefaultDashboardMakesNoPricingRequests(t *testing.T) {
	t.Setenv("OPSCART_PRICING_SOURCE", "")
	withPricingSource(t, pricingSourceDefault())
	if pricingSource != "none" {
		t.Fatalf("dashboard default pricing source = %q, want none", pricingSource)
	}
	counter := installCountingTransport(t)
	state, report := analysisFor(t)
	// Repeated scans, refreshes and clock-driven passes reuse one analyzer.
	for i := 0; i < 5; i++ {
		report, _ = buildCostAnalysis(state.costAnalyzer, "azure", azureResources())
	}
	if n := counter.calls.Load(); n != 0 {
		t.Fatalf("default dashboard made %d pricing requests, want 0", n)
	}
	if len(report.NodePoolCosts) != 1 {
		t.Fatalf("node pool discovery lost: %+v", report.NodePoolCosts)
	}
	pool := report.NodePoolCosts[0]
	if pool.Name != "workers" || pool.NodeCount != 2 || pool.VMSize != "Standard_D8s_v5" || pool.PricingAvailable || pool.PricingWarning == "" {
		t.Errorf("pool metadata or unavailable-pricing state wrong: %+v", pool)
	}
	if report.TotalMonthlyCost != 0 || pool.PricePerNodeMonth != 0 || pool.TotalMonthly != 0 {
		t.Errorf("legacy numeric zero contract changed: total=%v pool=%+v", report.TotalMonthlyCost, pool)
	}
	if report.PricingSource != "Pricing disabled" || report.Provider != "azure" {
		t.Errorf("report source/provider = %q/%q", report.PricingSource, report.Provider)
	}
	if len(report.OptimizationScenarios) != 0 {
		t.Errorf("savings scenarios shown without pricing: %+v", report.OptimizationScenarios)
	}
}

func TestExplicitAzurePricingStillWorks(t *testing.T) {
	for _, source := range []string{"auto", "embedded"} {
		withPricingSource(t, source)
		counter := installCountingTransport(t)
		state, report := analysisFor(t)
		if counter.calls.Load() != 1 || !report.NodePoolCosts[0].PricingAvailable || report.NodePoolCosts[0].PricePerNodeMonth <= 0 {
			t.Fatalf("%s: calls=%d pool=%+v", source, counter.calls.Load(), report.NodePoolCosts[0])
		}
		buildCostAnalysis(state.costAnalyzer, "azure", azureResources())
		if counter.calls.Load() != 1 {
			t.Errorf("%s: a repeated pass bypassed the 24h cache (%d calls)", source, counter.calls.Load())
		}
	}
}

type countingAWSProvider struct{ calls atomic.Int64 }

func (*countingAWSProvider) Provider() analyzer.CloudProvider { return analyzer.CloudProviderAWS }
func (c *countingAWSProvider) LookupOnDemandPrice(context.Context, analyzer.PriceRequest) (analyzer.PriceResult, error) {
	c.calls.Add(1)
	return analyzer.PriceResult{HourlyPrice: 0.5, Currency: "USD"}, nil
}
func (*countingAWSProvider) Capabilities() analyzer.PricingCapabilities {
	return analyzer.PricingCapabilities{OnDemand: true}
}
func (*countingAWSProvider) SourceDescription() string { return "fake aws" }

func awsResources() clusterstate.ClusterResources {
	node := pricedCostNode("a1", 4, 16)
	node.Spec.ProviderID = "aws:///us-east-1a/i-0123"
	node.Labels = map[string]string{"node.kubernetes.io/instance-type": "m5.xlarge", "topology.kubernetes.io/region": "us-east-1",
		"kubernetes.io/os": "linux", "eks.amazonaws.com/nodegroup": "ng"}
	return clusterstate.ClusterResources{Nodes: []*corev1.Node{node}}
}

func TestExplicitAWSPricingStillWorksAndDisabledNeverCallsIt(t *testing.T) {
	fake := &countingAWSProvider{}
	original := getAWSPricingProvider
	getAWSPricingProvider = func() analyzer.PricingProvider { return fake }
	t.Cleanup(func() { getAWSPricingProvider = original })

	withPricingSource(t, "aws-api")
	state := newServer([]string{"aws"}, &store.NullStore{}, 90, false).getState("aws")
	report, _ := buildCostAnalysis(state.costAnalyzer, "aws", awsResources())
	if fake.calls.Load() == 0 || !report.NodePoolCosts[0].PricingAvailable {
		t.Fatalf("aws-api did not price: calls=%d %+v", fake.calls.Load(), report.NodePoolCosts)
	}

	fake.calls.Store(0)
	withPricingSource(t, "none")
	state = newServer([]string{"aws"}, &store.NullStore{}, 90, false).getState("aws")
	report, _ = buildCostAnalysis(state.costAnalyzer, "aws", awsResources())
	if fake.calls.Load() != 0 || report.NodePoolCosts[0].PricingAvailable {
		t.Fatalf("disabled mode used the AWS provider: calls=%d", fake.calls.Load())
	}
}

func TestInvalidPricingSourceFailsClearly(t *testing.T) {
	for _, ok := range []string{"none", "auto", "embedded", "aws-api"} {
		if err := validatePricingSource(ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	err := validatePricingSource("free")
	if err == nil || !strings.Contains(err.Error(), `invalid --pricing-source "free"`) || !strings.Contains(err.Error(), "none") {
		t.Errorf("unclear error: %v", err)
	}
}

func TestCapacitySimulationAndSavingsWithPricingDisabled(t *testing.T) {
	withPricingSource(t, "none")
	state, report := analysisFor(t)
	_, infos := buildCostAnalysis(state.costAnalyzer, "azure", azureResources())
	if len(infos) != 2 {
		t.Fatalf("per-node evidence lost: %d", len(infos))
	}
	recs, savings := buildNodeOptimization(azureResources(), report, analyzer.NodeOptimizationSnapshotMetadata{ClusterID: "azure"})
	if len(recs) == 0 || recs[0].Classification == "" {
		t.Fatalf("capacity simulation produced nothing: %+v", recs)
	}
	if savings != nil {
		t.Errorf("savings were computed with pricing disabled: %+v", savings)
	}
}

// Disabling pricing must not change the JSON shape of the report: the same
// field names, with the monetary values at their unavailable/zero state.
func TestDisabledReportKeepsPublicJSONShape(t *testing.T) {
	keys := func(source string) map[string]string {
		withPricingSource(t, source)
		installCountingTransport(t)
		_, report := analysisFor(t)
		raw, _ := json.Marshal(report)
		var top map[string]any
		_ = json.Unmarshal(raw, &top)
		shape := map[string]string{}
		for k, v := range top {
			shape[k] = jsonType(v)
		}
		return shape
	}
	on, off := keys("auto"), keys("none")
	for k, typ := range on {
		if off[k] != typ && !(typ == "array" && off[k] == "null") && !(typ == "null" && off[k] == "array") {
			t.Errorf("field %q changed type: %q -> %q", k, typ, off[k])
		}
	}
	for k := range off {
		// pricing_warnings is omitempty: it appears whenever a pool has a
		// pricing warning, which is the existing unavailable semantics.
		if _, ok := on[k]; !ok && k != "pricing_warnings" {
			t.Errorf("field %q only exists when pricing is disabled", k)
		}
	}
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	case string:
		return "string"
	case float64:
		return "number"
	}
	return "bool"
}

func TestScanCompletionLogHasNoMonetaryValue(t *testing.T) {
	// The log line is built in acquisition_runtime.go; guard its format.
	src, err := exec.Command("grep", "-n", "scan complete", "acquisition_runtime.go").Output()
	if err != nil || strings.Contains(string(src), "$") || strings.Contains(string(src), "month") {
		t.Fatalf("scan-complete log presents money: %q %v", src, err)
	}
}

func TestHelmRendersPricingDefaultAndOptIn(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	render := func(args ...string) (string, error) {
		out, err := exec.Command(helm, append([]string{"template", "t", "../../helm/opscart-watcher"}, args...)...).CombinedOutput()
		return string(out), err
	}
	if out, err := render(); err != nil || !strings.Contains(out, "OPSCART_PRICING_SOURCE\n              value: \"none\"") {
		t.Errorf("default render: %v\n%.300s", err, out)
	}
	for _, mode := range []string{"auto", "embedded", "aws-api"} {
		if out, err := render("--set", "pricing.source="+mode); err != nil || !strings.Contains(out, "value: \""+mode+"\"") {
			t.Errorf("%s opt-in render: %v", mode, err)
		}
	}
	if out, err := render("--set", "pricing.source=bogus"); err == nil || !strings.Contains(out, "pricing.source must be one of") {
		t.Errorf("invalid value not rejected clearly: %v %.200s", err, out)
	}
}
