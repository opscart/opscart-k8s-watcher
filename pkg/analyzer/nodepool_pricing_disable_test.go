package analyzer

import "testing"

// The CLI keeps the Azure provider registered by default; only an explicit
// DisablePricing call (made by the dashboard) removes it.
func TestDisablePricingOnlyAffectsTheCallingAnalyzer(t *testing.T) {
	cli := NewNodePoolCostAnalyzer("")
	if _, ok := cli.providers[CloudProviderAzure]; !ok {
		t.Fatal("default analyzer lost its Azure provider")
	}
	dashboard := NewNodePoolCostAnalyzer("")
	dashboard.DisablePricing()
	if len(dashboard.providers) != 0 {
		t.Fatalf("DisablePricing left providers: %v", dashboard.providers)
	}
	if _, ok := cli.providers[CloudProviderAzure]; !ok {
		t.Error("disabling one analyzer affected another")
	}
	dashboard.SetPricingProvider(NewAzurePricingProvider())
	if _, ok := dashboard.providers[CloudProviderAzure]; !ok {
		t.Error("a provider cannot be registered after DisablePricing")
	}
}
