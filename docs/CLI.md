# CLI reference

`opscart-scan` is a one-shot, read-only command-line scanner. It shares
classification and storage contracts with the dashboard but runs in its own
process.

```bash
go build -o opscart-scan ./cmd/opscart-scan

./opscart-scan triage --cluster prod                    # Prioritized operational triage from the terminal
./opscart-scan triage --cluster prod --next-steps       # Include read-only kubectl inspection commands
./opscart-scan triage --cluster prod -n payments        # Limit triage to one namespace
./opscart-scan security --cluster prod                  # Workload security posture
./opscart-scan waste --cluster prod                     # Resource states and drift review
./opscart-scan network --cluster prod                   # NetworkPolicy gaps
./opscart-scan report --cluster prod                    # Generate an HTML report
./opscart-scan cloud-costs --cluster prod               # Provider-aware cost analysis (CLI)
```

Run `opscart-scan --help` for the complete command list, including `resources`,
`snapshot`, `find`, `config` and the cost-oriented commands.

Emergency triage also surfaces active Kubernetes node conditions with derived
severity, the Kubernetes-reported reason, compact workload and Pod placement
counts, and read-only `kubectl describe node` guidance. Healthy nodes add no
noise to the CLI output.

Generated next steps are inspection commands only. OpsCart does not
automatically apply, patch, delete, restart, scale, or otherwise modify
workloads.

## Cost commands

Cost analysis is a CLI capability and is not shown in the dashboard. See
[Cost Intelligence](07-Cost-Intelligence.md) and [Azure Billing](08-Azure-Billing.md).
Cost figures are public-pricing estimates, not invoices.
