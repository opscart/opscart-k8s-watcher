package main

import "testing"

// The CLI pricing default is unchanged by the dashboard's pricing-off default.
func TestScanPricingSourceDefaultRemainsAuto(t *testing.T) {
	t.Setenv("OPSCART_PRICING_SOURCE", "")
	if got := scanPricingSourceDefault(); got != "auto" {
		t.Fatalf("CLI pricing default = %q, want auto", got)
	}
}
