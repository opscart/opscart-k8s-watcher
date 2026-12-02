package main

import (
	"fmt"
	"strings"
	"testing"
)

// Exercises the redaction in investigation_failure_redaction.go, the same code the
// Evidence page preview runs. Selected raw lines are consumed in memory; only the
// redacted entries and omission reasons are ever reported.

// candidateExcerpt keeps independent blocks apart with a separator line.
func candidateExcerpt(blocks []redactedBlock) string {
	var parts []string
	for _, b := range blocks {
		parts = append(parts, strings.Join(b.Entries, "\n"))
	}
	return strings.Join(parts, "\n--\n")
}

var redactionSeeds = []string{"SEED-PW-1", "SEED-TOKEN", "sk_live_SEED123", "10.1.2.3", "5432", "/app/main.py", "/etc/app/ve.xml", "alice@example.org"}

func TestFailureBlockRedactionCandidates(t *testing.T) {
	const wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient' from /etc/app/ve.xml; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	for _, tc := range []struct {
		name   string
		lines  []string
		policy redactionPolicy
		want   []redactedBlock
	}{
		{"launcher with class names permitted", []string{
			"Error: Could not find or load main class com.example.missing.Main",
			"Caused by: java.lang.ClassNotFoundException: com.example.missing.Main",
			"ERROR heartbeat: downstream returned 503 token=SEED-TOKEN",
		}, redactionPolicy{classNames: true, useStructured: true}, []redactedBlock{
			{[]string{"launcher_error=main_class_not_found main_class=com.example.missing.Main", "Caused by: ClassNotFoundException"}, []string{omitMessage}},
			{nil, []string{omitFreeText}},
		}},
		{"launcher with class names not permitted", []string{
			"Error: Could not find or load main class com.example.missing.Main",
			"Caused by: java.lang.ClassNotFoundException: com.example.missing.Main",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"launcher_error=main_class_not_found", "Caused by: ClassNotFoundException"}, []string{omitClassNotAllow, omitMessage}},
		}},
		{"launcher class that looks like a credential", []string{
			"Error: Could not find or load main class sk_live_SEED123",
		}, redactionPolicy{classNames: true, useStructured: true}, []redactedBlock{
			{[]string{"launcher_error=main_class_not_found"}, []string{omitClassUnsafe}},
		}},
		{"python exception message withheld", []string{
			"Traceback (most recent call last):",
			`  File "/app/main.py", line 10, in <module>`,
			"ValueError: could not connect to db password=SEED-PW-1",
			"ERROR heartbeat status=503",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"ValueError"}, []string{omitBoilerplate, omitMessage}},
			{nil, []string{omitFreeText}},
		}},
		{"go runtime panic keeps its fixed reason, drops operands", []string{
			"panic: runtime error: index out of range [3] with length 3",
			"goroutine 1 [running]:",
			"main.main()",
			"exit status 2",
			"ERROR heartbeat failed: status 503",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"panic=runtime_error reason=index_out_of_range", "exit_status=2"}, nil},
			{nil, []string{omitFreeText}},
		}},
		{"go panic with free-text reason is withheld", []string{
			"panic: dial 10.1.2.3:5432 password=SEED-PW-1: connection refused",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{nil, []string{omitPanicReason}},
		}},
		{"node connection refusal keeps the symbol, drops the address", []string{
			"Error: connect ECONNREFUSED 10.1.2.3:5432",
			"    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16) {",
			`{"level":"error","msg":"downstream call failed","status":503}`,
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"error=ECONNREFUSED syscall=connect"}, []string{omitAddress}},
			{[]string{"status=503"}, nil},
		}},
		{"sdk diagnostic on the exception line", []string{
			"ERROR 1 --- [main] o.s.boot.SpringApplication : Application run failed",
			wrapper, springFrame, veWithAllFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative,
			"ERROR heartbeat status=503 password=SEED-PW-1",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"BeanCreationException", instantiated}, []string{omitFreeText, omitMessage, omitNativeBlock}},
			{nil, []string{omitFreeText}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(stamped(tc.lines...))
			got := redactFailureSelection(data, selectFailureBlocks(data), tc.policy)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("redacted = %q\nwant      %q", got, tc.want)
			}
			if len(got) != len(selectFailureBlocks(data).Blocks) {
				t.Error("independent blocks were merged or dropped")
			}
			everything := fmt.Sprint(got)
			for _, seed := range redactionSeeds {
				if strings.Contains(everything, seed) {
					t.Errorf("seeded value %q survived redaction", seed)
				}
			}
			if excerpt := candidateExcerpt(got); len(excerpt) > maxLogExcerptBytes {
				t.Errorf("candidate excerpt is %d bytes", len(excerpt))
			}
			t.Logf("entries=%q omissions=%q", entriesOf(got), omissionsOf(got))
		})
	}
}

func entriesOf(blocks []redactedBlock) [][]string {
	var out [][]string
	for _, b := range blocks {
		out = append(out, b.Entries)
	}
	return out
}

func omissionsOf(blocks []redactedBlock) [][]string {
	var out [][]string
	for _, b := range blocks {
		out = append(out, b.Omissions)
	}
	return out
}

// Regression: SDK status and symbol, including the native-only shape where a blank
// record precedes Status:. The compact selection omits the Status line, so the
// selector alone loses the diagnostic; the existing extractor, applied to the
// exception's own source segment, keeps it.
func TestFailureBlockRedactionKeepsStructuredSDKDiagnostic(t *testing.T) {
	const wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient'; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	nativeOnly := []string{wrapper, springFrame, veWithoutFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative}
	data := []byte(stamped(nativeOnly...))
	selection := selectFailureBlocks(data)

	for _, line := range selection.Blocks[0].Lines {
		if strings.Contains(line, "Status:") {
			t.Fatal("the compact selection should not carry the Status line itself")
		}
	}
	if selection.Blocks[0].End != 7 { // the Status line is within the block's source span
		t.Fatalf("block span ends at %d, want the Status line at 7", selection.Blocks[0].End)
	}
	extractor := sanitizedLogExcerpt(data)
	if !strings.Contains(extractor, instantiated) {
		t.Fatalf("existing extractor lost the diagnostic: %q", extractor)
	}
	selectorOnly := candidateExcerpt(redactFailureSelection(data, selection, redactionPolicy{}))
	if strings.Contains(selectorOnly, "status_code=571") || strings.Contains(selectorOnly, "VE_ERROR_CANNOT_VERIFY_CERT") {
		t.Fatalf("selector-only flow should show the gap: %q", selectorOnly)
	}
	flow := candidateExcerpt(redactFailureSelection(data, selection, redactionPolicy{useStructured: true}))
	if !strings.Contains(flow, instantiated) {
		t.Errorf("new flow lost the status and symbol: %q", flow)
	}
	t.Logf("extractor=%q selectorOnly=%q flow=%q", extractor, selectorOnly, flow)
}

// Utility: the launcher's missing class survives when class names are permitted,
// and a refused connection keeps its symbol while the internal address does not.
func TestFailureBlockRedactionUtility(t *testing.T) {
	launcher := []byte(stamped("Error: Could not find or load main class com.example.missing.Main"))
	got := candidateExcerpt(redactFailureSelection(launcher, selectFailureBlocks(launcher), redactionPolicy{classNames: true, useStructured: true}))
	if !strings.Contains(got, "main_class=com.example.missing.Main") {
		t.Errorf("missing main class lost: %q", got)
	}
	refused := []byte(stamped("Error: connect ECONNREFUSED 10.1.2.3:5432"))
	got = candidateExcerpt(redactFailureSelection(refused, selectFailureBlocks(refused), redactionPolicy{useStructured: true}))
	if !strings.Contains(got, "ECONNREFUSED") || strings.Contains(got, "10.1.2.3") || strings.Contains(got, "5432") {
		t.Errorf("refusal not preserved cleanly: %q", got)
	}
}

// Two independent failures that reuse one exception class, separated by an
// unrelated record. Only the first has a native-only status (after a blank record).
func TestFailureBlockRedactionKeepsDiagnosticsWithTheirOwnException(t *testing.T) {
	const (
		wrapper  = "org.example.boot.BeanCreationException: Error creating bean 'veClient'; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
		otherVe  = "Caused by: example.sdk.VeException: Failed to instantiate LibraryContext object, status code: 612; description: VE_ERROR_NETWORK_TIMEOUT"
		first    = "Caused by: VeException operation=instantiate_LibraryContext status_code=571 error=VE_ERROR_CANNOT_VERIFY_CERT"
		second   = "Caused by: VeException operation=instantiate_LibraryContext status_code=612 error=VE_ERROR_NETWORK_TIMEOUT"
		noStatus = "Caused by: VeException"
	)
	firstBlock := []string{wrapper, springFrame, veWithoutFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative}
	for _, tc := range []struct {
		name        string
		secondBlock []string
		want        []redactedBlock
	}{
		{"second block has a different status", []string{wrapper, springFrame, otherVe, veFrame}, []redactedBlock{
			{[]string{"BeanCreationException", first}, []string{omitMessage, omitNativeBlock}},
			{[]string{"BeanCreationException", second}, []string{omitMessage}},
		}},
		{"second block has no status", []string{wrapper, springFrame, veWithoutFacts, veFrame}, []redactedBlock{
			{[]string{"BeanCreationException", first}, []string{omitMessage, omitNativeBlock}},
			{[]string{"BeanCreationException", noStatus}, []string{omitMessage}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(append(append([]string{}, firstBlock...), "INFO heartbeat ok password=SEED-PW-1"), tc.secondBlock...)
			data := []byte(stamped(lines...))
			selection := selectFailureBlocks(data)
			if len(selection.Blocks) != 2 {
				t.Fatalf("selected %d blocks, want 2", len(selection.Blocks))
			}
			got := redactFailureSelection(data, selection, redactionPolicy{useStructured: true})
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("redacted = %q\nwant      %q", got, tc.want)
			}
			if strings.Contains(fmt.Sprint(got[1]), "571") || strings.Contains(fmt.Sprint(got[1]), "VE_ERROR_CANNOT_VERIFY_CERT") {
				t.Error("the first block's status was copied into the second")
			}
		})
	}
}

func TestFailureBlockPositionsAndConflictingNativeStatus(t *testing.T) {
	const wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient'; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	lines := []string{wrapper, springFrame, veWithoutFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative, "INFO heartbeat ok", wrapper, springFrame, veWithoutFacts, veFrame}
	selection := selectFailureBlocks([]byte(stamped(lines...)))
	want := []failureBlock{{Positions: []int{0, 2, 4}, Start: 0, End: 7}, {Positions: []int{9, 11}, Start: 9, End: 12}}
	if len(selection.Blocks) != 2 {
		t.Fatalf("blocks = %d", len(selection.Blocks))
	}
	for i, b := range selection.Blocks {
		if fmt.Sprint(b.Positions, b.Start, b.End) != fmt.Sprint(want[i].Positions, want[i].Start, want[i].End) {
			t.Errorf("block %d positions=%v span=%d-%d", i, b.Positions, b.Start, b.End)
		}
	}

	// An exception that already reports one status, followed by a native block that
	// reports another, has an ambiguous association: keep the exception's own
	// status, omit the other with a reason, and never show the second status.
	conflicting := []string{wrapper, springFrame, veWithAllFacts, veFrame, nativeHeaderLn, nativeFrame, "", "Status: 612 VE_ERROR_NETWORK_TIMEOUT"}
	data := []byte(stamped(conflicting...))
	got := redactFailureSelection(data, selectFailureBlocks(data), redactionPolicy{useStructured: true})
	if len(got) != 1 || strings.Contains(fmt.Sprint(got), "612") || !strings.Contains(fmt.Sprint(got), instantiated) {
		t.Errorf("redacted = %q", got)
	}
	if !strings.Contains(fmt.Sprint(got[0].Omissions), omitAmbiguous) {
		t.Errorf("omissions = %q, want %q", got[0].Omissions, omitAmbiguous)
	}
}
