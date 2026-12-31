package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

// compareStatus is the row status the operator sees. It renames the engine's
// pairing and configuration and keeps their meaning.
type compareStatus string

const (
	statusChanged       compareStatus = "changed"
	statusReferenceOnly compareStatus = "reference-only"
	statusTargetOnly    compareStatus = "target-only"
	statusIncomplete    compareStatus = "incomplete"
	statusNotComparable compareStatus = "not-comparable"
	statusUnchanged     compareStatus = "unchanged"
)

// compareStatuses is the order rows are sorted in by status.
var compareStatuses = []compareStatus{statusChanged, statusReferenceOnly, statusTargetOnly,
	statusIncomplete, statusNotComparable, statusUnchanged}

var compareHealthValues = []compare.HealthStatus{compare.HealthSame, compare.HealthDifferent, compare.HealthUnknown}

func (s compareStatus) Label() string {
	switch s {
	case statusChanged:
		return "Changed"
	case statusReferenceOnly:
		return "Reference only"
	case statusTargetOnly:
		return "Target only"
	case statusIncomplete:
		return "Incomplete"
	case statusNotComparable:
		return "Not comparable"
	}
	return "Unchanged"
}

// drift reports whether the status is an established difference. Missing
// evidence never is.
func (s compareStatus) drift() bool {
	return s == statusChanged || s == statusReferenceOnly || s == statusTargetOnly
}

func statusOf(w compare.Workload) compareStatus {
	switch w.Pairing {
	case compare.PairingReferenceOnly:
		return statusReferenceOnly
	case compare.PairingTargetOnly:
		return statusTargetOnly
	case compare.PairingPaired:
		switch w.Configuration {
		case compare.ConfigurationMatch:
			return statusUnchanged
		case compare.ConfigurationDifferent:
			return statusChanged
		case compare.ConfigurationIncomplete:
			return statusIncomplete
		}
	}
	return statusNotComparable
}

// compareValue is one displayed side of a field. State is declared, absent,
// protected, unknown or unavailable; "none" is a field that does not apply.
type compareValue struct {
	Text  string `json:"text"`
	State string `json:"state"`
}

var noValue = compareValue{Text: "—", State: "none"}

func presentValue(text string) compareValue { return compareValue{Text: text, State: "declared"} }

func valueOf(id compare.FieldID, v compare.Value) compareValue {
	presence := strings.HasSuffix(string(id), "presence")
	switch v.State {
	case compare.ValueProtected:
		return compareValue{Text: "Protected", State: "protected"}
	case compare.ValueAbsent:
		if presence {
			return compareValue{Text: "Missing", State: "absent"}
		}
		return compareValue{Text: "Not set", State: "absent"}
	}
	if v.Text == "" {
		return presentValue("Present")
	}
	return presentValue(v.Text)
}

// compareDifference is one differing field, or one that could not be
// compared (Gap).
type compareDifference struct {
	ID        compare.FieldID `json:"id"`
	Label     string          `json:"label"`
	Where     string          `json:"where"`
	Group     string          `json:"group"`
	Reference compareValue    `json:"reference"`
	Target    compareValue    `json:"target"`
	// Gap says why the field could not be compared.
	Gap string `json:"gap,omitempty"`
	// Images holds both full references of an image difference.
	Images *compare.Images `json:"images,omitempty"`
}

type compareRow struct {
	Kind   compare.Kind  `json:"kind"`
	Name   string        `json:"name"`
	Status compareStatus `json:"status"`
	// Partial: the status rests on incomplete evidence.
	Partial     bool                 `json:"partial"`
	Field       string               `json:"field"`
	Where       string               `json:"where"`
	Reference   compareValue         `json:"reference"`
	Target      compareValue         `json:"target"`
	Differences []compareDifference  `json:"differences"`
	Gaps        []compareDifference  `json:"gaps"`
	Reasons     []string             `json:"reasons"`
	Limitations []string             `json:"limitations"`
	Compared    int                  `json:"compared"`
	Applicable  int                  `json:"applicable"`
	Health      compare.HealthStatus `json:"health"`
	RefState    string               `json:"reference_state"`
	TgtState    string               `json:"target_state"`
	RefScaling  string               `json:"reference_scaling"`
	TgtScaling  string               `json:"target_scaling"`
}

// Groups splits the differences under their headings.
func (r compareRow) Groups() []compareRowGroup {
	var out []compareRowGroup
	for _, name := range compareGroups {
		group := compareRowGroup{Name: name}
		for _, d := range r.Differences {
			if d.Group == name {
				group.Differences = append(group.Differences, d)
			}
		}
		if len(group.Differences) > 0 {
			out = append(out, group)
		}
	}
	return out
}

type compareRowGroup struct {
	Name        string
	Differences []compareDifference
}

// compareView is the presentation of one result. It is made only from the
// result, so it holds nothing the engine protects.
type compareView struct {
	Rows []compareRow
	// Revision identifies what is shown. An export of another result has
	// another one. It does not cover times.
	Revision string
}

func buildCompareView(result *compare.Result) compareView {
	view := compareView{Rows: make([]compareRow, 0, len(result.Workloads))}
	for _, w := range result.Workloads {
		view.Rows = append(view.Rows, buildCompareRow(w))
	}
	view.Revision = compareRevision(result, view.Rows)
	return view
}

func buildCompareRow(w compare.Workload) compareRow {
	row := compareRow{
		Kind: w.Kind, Name: w.Name, Status: statusOf(w), Health: w.Health.Status,
		Reference: noValue, Target: noValue, Field: "—",
		Compared: w.Coverage.Compared, Applicable: w.Coverage.Applicable,
		RefState: healthText(w.Health.Reference), TgtState: healthText(w.Health.Target),
	}
	for _, reason := range w.Reasons {
		row.Reasons = append(row.Reasons, reasonText(reason))
	}
	for _, category := range w.Coverage.Limitations {
		row.Limitations = append(row.Limitations, strings.ReplaceAll(string(category), "-", " "))
	}
	if w.Scaling != nil {
		row.RefScaling, row.TgtScaling = scalingText(w.Scaling.Reference), scalingText(w.Scaling.Target)
	}
	for _, d := range w.Differences {
		row.Differences = append(row.Differences, compareDifference{
			ID: d.Field, Label: compareFieldLabel(d.Field, d.Location.Probe), Where: compareLocation(d.Location),
			Group: compareGroup(d.Field), Reference: valueOf(d.Field, d.Reference), Target: valueOf(d.Field, d.Target),
			Images: d.Images,
		})
	}
	unavailable := compareValue{Text: "Unavailable", State: "unavailable"}
	for _, g := range w.Unavailable {
		row.Gaps = append(row.Gaps, compareDifference{
			ID: g.Field, Label: compareFieldLabel(g.Field, g.Location.Probe), Where: compareLocation(g.Location),
			Group: compareGroup(g.Field), Reference: unavailable, Target: unavailable, Gap: reasonText(g.Reason),
		})
	}
	summarizeCompareRow(&row, w)
	return row
}

// summarizeCompareRow fills the main table's columns.
func summarizeCompareRow(row *compareRow, w compare.Workload) {
	switch row.Status {
	case statusChanged:
		row.Partial = !w.Coverage.Complete
		first := row.Differences[0]
		row.Field, row.Where = first.Label, first.Where
		row.Reference, row.Target = first.Reference, first.Target
		if more := len(row.Differences) - 1; more > 0 {
			row.Field += " +" + strconv.Itoa(more) + " more"
		}
	case statusReferenceOnly:
		row.Partial = len(w.Reasons) > 0
		row.Field = "Workload"
		row.Reference, row.Target = presentValue("Present"), compareValue{Text: "Missing", State: "absent"}
	case statusTargetOnly:
		row.Partial = len(w.Reasons) > 0
		row.Field = "Workload"
		row.Reference, row.Target = compareValue{Text: "Missing", State: "absent"}, presentValue("Present")
	case statusIncomplete:
		row.Field = strconv.Itoa(len(row.Gaps)) + " not compared"
		if len(row.Gaps) == 0 {
			row.Field = "Evidence missing"
		}
		row.Reference = compareValue{Text: "Unavailable", State: "unavailable"}
		row.Target = row.Reference
	case statusNotComparable:
		unknown := compareValue{Text: "Unknown", State: "unknown"}
		row.Reference, row.Target = unknown, unknown
		if w.Health.Reference != nil {
			row.Reference = presentValue("Present")
		}
		if w.Health.Target != nil {
			row.Target = presentValue("Present")
		}
		if len(row.Reasons) > 0 {
			row.Field = row.Reasons[len(row.Reasons)-1]
		}
	}
}

func healthText(h *compare.SideHealth) string {
	if h == nil {
		return "no workload seen"
	}
	text := strings.ReplaceAll(string(h.State), "-", " ")
	if h.Reason != "" {
		text += " (" + strings.ReplaceAll(string(h.Reason), "-", " ") + ")"
	}
	return text
}

// scalingText says who owns the replica count. A count an autoscaler owns is
// information, not configuration.
func scalingText(s compare.SideScaling) string {
	switch s.Mode {
	case compare.ScalingStatic:
		return "static, " + strconv.Itoa(int(s.Replicas)) + " replicas"
	case compare.ScalingHPA:
		return "autoscaled (HPA)"
	case compare.ScalingAmbiguous:
		return "autoscaler association ambiguous"
	}
	return "autoscaler evidence unknown"
}

func compareRevision(result *compare.Result, rows []compareRow) string {
	evidence := slices.Clone(result.Evidence)
	for i := range evidence {
		evidence[i].Reference.Since, evidence[i].Target.Since = time.Time{}, time.Time{}
	}
	body, err := json.Marshal([]any{result.Policy, result.Reference, result.Target, evidence, rows})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:8])
}
