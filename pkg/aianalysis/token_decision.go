package aianalysis

import "github.com/opscart/opscart-k8s-watcher/pkg/investigation"

// reviewTokenDecision replaces the model's decision with the local token
// diagnosis when one applies. investigation.DiagnoseToken decides what a
// failed token request establishes; this adapter only displays it.
func reviewTokenDecision(lc localCase, d *incidentDecision) error {
	r, ok, err := investigation.DiagnoseToken(lc.Case)
	if ok {
		lc.adopt(r, d)
	}
	return err
}
