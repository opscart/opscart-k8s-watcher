package aianalysis

import "github.com/opscart/opscart-k8s-watcher/pkg/investigation"

// reviewVolumeDecision replaces the model's decision with the local volume
// diagnosis when one applies. investigation.DiagnoseVolume decides what an
// unscheduled pod and its claim lookups establish; it never supports creating
// or swapping a claim.
func reviewVolumeDecision(lc localCase, d *incidentDecision) error {
	r, ok, err := investigation.DiagnoseVolume(lc.Case)
	if ok {
		lc.adopt(r, d)
	}
	return err
}
