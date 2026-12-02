package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Synthetic fixtures only. Selected raw text is compared in memory and never
// logged: failure messages say what they say, so a mismatch reports line counts.

func assertBlocks(t *testing.T, got failureSelection, want failureSelection) {
	t.Helper()
	got.Blocks = append([]failureBlock(nil), got.Blocks...) // positions have their own tests
	for i := range got.Blocks {
		got.Blocks[i].Positions, got.Blocks[i].Start, got.Blocks[i].End = nil, 0, 0
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("selection differs: blocks=%d want=%d ambiguous=%v/%v omittedBlocks=%d/%d",
			len(got.Blocks), len(want.Blocks), got.Ambiguous, want.Ambiguous, got.OmittedBlocks, want.OmittedBlocks)
		for i := 0; i < len(got.Blocks) && i < len(want.Blocks); i++ {
			if !reflect.DeepEqual(got.Blocks[i], want.Blocks[i]) {
				t.Errorf("block %d: lines=%d want=%d omitted=%d/%d truncated=%v/%v", i, len(got.Blocks[i].Lines), len(want.Blocks[i].Lines),
					got.Blocks[i].Omitted, want.Blocks[i].Omitted, got.Blocks[i].Truncated, want.Blocks[i].Truncated)
				for j := 0; j < len(got.Blocks[i].Lines) && j < len(want.Blocks[i].Lines); j++ {
					if got.Blocks[i].Lines[j] != want.Blocks[i].Lines[j] {
						t.Errorf("block %d line %d differs", i, j)
					}
				}
			}
		}
	}
}

func block(omitted int, lines ...string) failureBlock {
	return failureBlock{Lines: lines, Omitted: omitted}
}

func TestSelectFailureBlocks(t *testing.T) {
	const wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient'; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	for _, tc := range []struct {
		name  string
		lines []string
		want  failureSelection
	}{
		{"launcher failure keeps message and class; adjacent downstream 503 stays separate", []string{
			"INFO  launching app",
			"Error: Could not find or load main class com.example.missing.Main",
			"Caused by: java.lang.ClassNotFoundException: com.example.missing.Main",
			"ERROR heartbeat: downstream returned 503",
			"INFO heartbeat ok",
		}, failureSelection{Ambiguous: true, Blocks: []failureBlock{
			block(0, "Error: Could not find or load main class com.example.missing.Main", "Caused by: java.lang.ClassNotFoundException: com.example.missing.Main"),
			block(0, "ERROR heartbeat: downstream returned 503"),
		}}},
		{"python exception keeps its diagnostic message", []string{
			"INFO starting",
			"Traceback (most recent call last):",
			`  File "/app/main.py", line 10, in <module>`,
			"    connect()",
			"ValueError: could not connect to db password=SEED-PW-1",
			"ERROR heartbeat status=503",
		}, failureSelection{Ambiguous: true, Blocks: []failureBlock{
			block(2, "Traceback (most recent call last):", "ValueError: could not connect to db password=SEED-PW-1"),
			block(0, "ERROR heartbeat status=503"),
		}}},
		{"go panic keeps its reason and termination; stack omitted", []string{
			"2026/11/30 10:15:00 starting",
			"panic: runtime error: index out of range [3] with length 3",
			"",
			"goroutine 1 [running]:",
			"main.main()",
			"\t/app/main.go:12 +0x1d",
			"exit status 2",
			"ERROR heartbeat failed: status 503",
		}, failureSelection{Ambiguous: true, Blocks: []failureBlock{
			block(3, "panic: runtime error: index out of range [3] with length 3", "exit status 2"),
			block(0, "ERROR heartbeat failed: status 503"),
		}}},
		{"logged throwable, cause chain and native block stay in one block", []string{
			"ERROR 1 --- [main] o.s.boot.SpringApplication : Application run failed",
			wrapper, springFrame, veWithAllFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative,
			"ERROR heartbeat status=503",
		}, failureSelection{Ambiguous: true, Blocks: []failureBlock{
			block(3, "ERROR 1 --- [main] o.s.boot.SpringApplication : Application run failed", wrapper, veWithAllFacts, nativeHeaderLn),
			block(0, "ERROR heartbeat status=503"),
		}}},
		{"two independent failures are both preserved, neither preferred", []string{
			"ERROR payment worker stopped: queue unavailable",
			"INFO retrying",
			"ERROR report generator stopped: template missing",
		}, failureSelection{Ambiguous: true, Blocks: []failureBlock{
			block(0, "ERROR payment worker stopped: queue unavailable"),
			block(0, "ERROR report generator stopped: template missing"),
		}}},
		{"a single failure is not ambiguous", []string{"ERROR cache warm failed", "\tat example.Cache.warm(Cache.java:9)"},
			failureSelection{Blocks: []failureBlock{block(1, "ERROR cache warm failed")}}},
		{"routine logs select nothing", []string{"INFO started", "WARN slow response", "DEBUG tick"}, failureSelection{}},
		{"many failures keep the first and the latest two", []string{"ERROR one", "ERROR two", "ERROR three", "ERROR four", "ERROR five"},
			failureSelection{Ambiguous: true, OmittedBlocks: 2, Blocks: []failureBlock{block(0, "ERROR one"), block(0, "ERROR four"), block(0, "ERROR five")}}},
		{"long cause chain keeps first, informative middle and root", []string{
			"java.lang.IllegalStateException: startup failed",
			"Caused by: example.A: wrapper detail",
			"Caused by: example.B: wrapper detail",
			"Caused by: example.C: pool exhausted after 30 seconds waiting for connection",
			"Caused by: example.D: wrapper detail",
			"Caused by: example.E: socket closed",
		}, failureSelection{Blocks: []failureBlock{
			block(2, "java.lang.IllegalStateException: startup failed", "Caused by: example.A: wrapper detail", "Caused by: example.C: pool exhausted after 30 seconds waiting for connection", "Caused by: example.E: socket closed"),
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBlocks(t, selectFailureBlocks([]byte(stamped(tc.lines...))), tc.want)
		})
	}
}

func TestSelectFailureBlocksBoundsLongLines(t *testing.T) {
	got := selectFailureBlocks([]byte(stamped("ERROR " + strings.Repeat("x", 600))))
	if len(got.Blocks) != 1 || !got.Blocks[0].Truncated || len(got.Blocks[0].Lines[0]) > maxBlockLineBytes+len(failureBlockTailEnd) {
		t.Fatalf("selection = %d blocks, truncated=%v", len(got.Blocks), len(got.Blocks) == 1 && got.Blocks[0].Truncated)
	}
}

// The block preview is connected to exactly one place: the Evidence page's preview
// handler. It must stay out of every AI provider path, and neither the handler nor
// the code it runs may reach the provider, the incident store or application logs.
func TestFailureBlockPreviewBoundaries(t *testing.T) {
	allowedUsers := map[string]bool{
		"investigation_failure_block.go":     true,
		"investigation_failure_redaction.go": true,
		"investigation_failure_preview.go":   true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if !allowedUsers[file] && (strings.Contains(text, "selectFailureBlocks") || strings.Contains(text, "redactFailureSelection")) {
			t.Errorf("%s uses the failure-block preview; only the preview handler may", file)
		}
		if allowedUsers[file] {
			for _, forbidden := range []string{"aiProvider", ".Analyze(", "aianalysis", "srv.db", "getState(", "log.Print", "log.Fatal", "slog.", "database/sql", "os.Stdout", "os.Stderr"} {
				if strings.Contains(text, forbidden) {
					t.Errorf("%s references %q", file, forbidden)
				}
			}
		}
	}
	page, err := os.ReadFile("templates/investigation.html")
	if err != nil {
		t.Fatal(err)
	}
	script := string(page)
	for _, want := range []string{"/api/investigation/failure-blocks/preview", "inv-block-preview"} {
		if !strings.Contains(script, want) {
			t.Errorf("Evidence page lacks %q", want)
		}
	}
	if i := strings.Index(script, "inv-block-preview-output"); i >= 0 && strings.Contains(script[i:], "innerHTML") {
		t.Error("the preview must render with textContent, never innerHTML")
	}
}

func TestSelectFailureBlocksExcludesPEMRegions(t *testing.T) {
	inside := []string{"-----BEGIN PRIVATE KEY-----", "ERROR inside secret failure", "Caused by: example.InsideException: x", "-----END PRIVATE KEY-----"}
	got := selectFailureBlocks([]byte(stamped(append(append([]string{}, inside...), "ERROR outside failure")...)))
	assertBlocks(t, got, failureSelection{Blocks: []failureBlock{block(0, "ERROR outside failure")}})
	if got.Blocks[0].Start != 4 {
		t.Errorf("outside block starts at line %d, want 4", got.Blocks[0].Start)
	}
	unterminated := selectFailureBlocks([]byte(stamped("ERROR before", "-----BEGIN PRIVATE KEY-----", "ERROR after the key starts")))
	assertBlocks(t, unterminated, failureSelection{Blocks: []failureBlock{block(0, "ERROR before")}})
}
