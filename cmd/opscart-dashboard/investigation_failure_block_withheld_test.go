package main

import "testing"

// Fixtures written after selectFailureBlocks was frozen (git blob a394b5a). Each
// states the selection a reader would want; the logic was not adjusted afterward.
// Cases the frozen logic misses are asserted as their current, empty result and
// marked KNOWN GAP so the suite documents rather than hides them.
func TestSelectFailureBlocksWithheldFixtures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		want  failureSelection
		gap   string // non-empty: the desired selection the frozen logic does not produce
	}{
		{"node error with property detail and adjacent downstream 503", []string{
			"Error: connect ECONNREFUSED 10.1.2.3:5432",
			"    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16) {",
			"  errno: -111,",
			"  code: 'ECONNREFUSED',",
			"  syscall: 'connect'",
			"}",
			`{"level":"error","msg":"downstream call failed","status":503}`,
		}, failureSelection{Ambiguous: true, Blocks: []failureBlock{
			block(4, "Error: connect ECONNREFUSED 10.1.2.3:5432"),
			block(0, `{"level":"error","msg":"downstream call failed","status":503}`),
		}}, ""},
		{"jvm thread death with adjacent heartbeat", []string{
			`Exception in thread "main" java.lang.OutOfMemoryError: Java heap space`,
			"\tat example.Loader.read(Loader.java:40)",
			"ERROR heartbeat failed",
		}, failureSelection{Ambiguous: true, Blocks: []failureBlock{
			block(1, `Exception in thread "main" java.lang.OutOfMemoryError: Java heap space`),
			block(0, "ERROR heartbeat failed"),
		}}, ""},
		{"dotnet unhandled exception", []string{
			"Unhandled exception. System.InvalidOperationException: Sequence contains no elements",
			"   at System.Linq.ThrowHelper.ThrowNoElementsException()",
			"   at Example.Program.Main(String[] args) in /src/Program.cs:line 14",
		}, failureSelection{}, "one block: the unhandled exception line, 2 frames omitted"},
		{"rust panic", []string{
			"thread 'main' panicked at src/main.rs:5:14:",
			"called `Result::unwrap()` on an `Err` value: ParseIntError { kind: InvalidDigit }",
			"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
		}, failureSelection{}, "one block: the panic location line and its message"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBlocks(t, selectFailureBlocks([]byte(stamped(tc.lines...)), logFailures{}), tc.want)
		})
	}
}
