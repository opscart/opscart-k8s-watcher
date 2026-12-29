package logsignal

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	javaFrames = "\tat com.example.orders.OrderRepository.find(OrderRepository.java:118)\n"
	netFrames  = "   at Example.Orders.Repository.FindAsync(String id) in /src/Repository.cs:line 41\n"
	sslFailed  = "The SSL connection could not be established, see inner exception."
	untrusted  = "The remote certificate is invalid because of errors in the certificate chain: UntrustedRoot"
)

// Each family of exception report, logged as one JSON record of every length
// that is read.
func TestExceptionFields(t *testing.T) {
	const azure = "Azure.RequestFailedException: This request is not authorized to perform this operation using this permission.\nStatus: 403 (This request is not authorized to perform this operation using this permission.)\nErrorCode: AuthorizationPermissionMismatch\n"
	type want struct{ exception, outer, reason, file, code string }
	for _, c := range []struct {
		name   string
		fields func(java, net string) map[string]any
		want   want
	}{
		{"java: frames alone under a typed error", func(j, _ string) map[string]any {
			return map[string]any{"level": "error", "msg": "cannot store batch", "error": map[string]any{"type": "com.example.StoreException", "message": "partition is sealed", "stack": j}}
		}, want{"com.example.StoreException", "", "partition is sealed", "OrderRepository.java", ""}},
		{"java: frames alone beside the exception", func(j, _ string) map[string]any {
			return map[string]any{"level": "error", "message": "cannot store batch", "exception": "com.example.StoreException: partition is sealed", "stack": j}
		}, want{"com.example.StoreException", "", "partition is sealed", "OrderRepository.java", ""}},
		{"java: a printed cause", func(j, _ string) map[string]any {
			return map[string]any{"level": "error", "message": "cannot store batch", "stack_trace": "com.example.StoreException: batch lost\n" + j + "Caused by: java.net.ConnectException: Connection refused\n\tat java.net.Socket.connect(Socket.java:606)"}
		}, want{"java.net.ConnectException", "com.example.StoreException", "Connection refused", "Socket.java", ""}},
		{"net: causes on one line", func(_, n string) map[string]any {
			return map[string]any{"Level": "Error", "Message": "call failed", "Exception": "System.Net.Http.HttpRequestException: " + sslFailed +
				" ---> System.Security.Authentication.AuthenticationException: " + untrusted + "\n" + n + "   --- End of inner exception stack trace ---\n   at Example.Client.Send() in /src/Client.cs:line 9"}
		}, want{"System.Security.Authentication.AuthenticationException", "System.Net.Http.HttpRequestException", untrusted, "Repository.cs", ""}},
		{"net: causes on their own lines", func(_, n string) map[string]any {
			return map[string]any{"Level": "Error", "Message": "call failed", "Exception": "System.Net.Http.HttpRequestException: " + sslFailed +
				"\n ---> System.Security.Authentication.AuthenticationException: " + untrusted + "\n" + n + "   --- End of inner exception stack trace ---"}
		}, want{"System.Security.Authentication.AuthenticationException", "System.Net.Http.HttpRequestException", untrusted, "Repository.cs", ""}},
		{"net: causes as objects", func(_, n string) map[string]any {
			return map[string]any{"Level": "Error", "Message": "call failed", "Exception": map[string]any{"Type": "System.Net.Http.HttpRequestException", "Message": sslFailed,
				"InnerException": map[string]any{"Type": "System.Security.Authentication.AuthenticationException", "Message": untrusted, "StackTrace": n}}}
		}, want{"System.Security.Authentication.AuthenticationException", "System.Net.Http.HttpRequestException", untrusted, "Repository.cs", ""}},
		{"net: serialized exception, three deep", func(_, n string) map[string]any {
			return map[string]any{"level": "error", "message": "call failed", "exception": map[string]any{"ClassName": "System.AggregateException", "Message": "One or more errors occurred.", "StackTraceString": n,
				"InnerException": map[string]any{"ClassName": "System.Net.Http.HttpRequestException", "Message": sslFailed,
					"InnerException": map[string]any{"ClassName": "System.Security.Authentication.AuthenticationException", "Message": untrusted}}}}
		}, want{"System.Security.Authentication.AuthenticationException", "System.AggregateException", untrusted, "Repository.cs", ""}},
		{"python: a printed traceback", func(j, _ string) map[string]any {
			frames := strings.Repeat("  File \"/app/repo.py\", line 41, in find\n    return run(query)\n", 1+len(j)/70)
			return map[string]any{"level": "ERROR", "message": "job failed", "exc_info": "Traceback (most recent call last):\n" + frames + "psycopg.OperationalError: database orders is starting up"}
		}, want{"psycopg.OperationalError", "", "database orders is starting up", "repo.py", ""}},
		{"azure: status and service code", func(_, n string) map[string]any {
			return map[string]any{"level": "error", "message": "blob write failed", "exception": azure + n}
		}, want{"Azure.RequestFailedException", "", "", "Repository.cs", "AuthorizationPermissionMismatch"}},
	} {
		for _, kib := range []int{0, 8, 15, 17, 32, 60} {
			b, err := json.Marshal(c.fields(strings.Repeat(javaFrames, 1+kib<<10/(len(javaFrames)+3)), strings.Repeat(netFrames, 1+kib<<10/(len(netFrames)+3))))
			if err != nil {
				t.Fatal(err)
			}
			got, failures := failuresIn(kubeletTime + string(b) + "\n")
			if len(failures) != 1 || got.Omitted != 0 {
				t.Errorf("%s, %d bytes: %d failures, %+v", c.name, len(b), len(failures), got)
				continue
			}
			d := failures[0].Detail
			if is := (want{d.Exception, d.Failure.Outer, d.Failure.Reported.Text, d.File, d.Reason}); is.exception != c.want.exception || is.outer != c.want.outer ||
				c.want.reason != "" && is.reason != c.want.reason || is.file != c.want.file || is.code != c.want.code {
				t.Errorf("%s, %d bytes:\n%+v, want\n%+v", c.name, len(b), is, c.want)
			}
			if c.want.code != "" && (!strings.Contains(d.Failure.Reported.Text, "not authorized") || !strings.Contains(d.Failure.Reported.Text, "403")) {
				t.Errorf("%s: reason %+v", c.name, d.Failure.Reported)
			}
		}
	}
}

// An arrow links two exceptions only where an exception stands on each side.
func TestInlineCauses(t *testing.T) {
	for line, parts := range map[string]int{
		"System.A.OuterException: x ---> System.B.InnerException: y":                                        2,
		"2026-12-28 10:00:00 ERROR System.A.OuterException: x ---> System.B.InnerException (0x80131904): y": 2,
		"A.XException: x ---> (Inner Exception #0) A.YException: y ---> A.ZException: z":                    3,
		" ---> System.B.InnerException: y":                                                                  1,
		"route a ---> b changed":                                                                            1,
		"System.A.OuterException: moved a ---> b":                                                           1,
		"see docs ---> System.B.InnerException: y":                                                          1,
		"A.XException: " + strings.Repeat("a ---> A.YException: ", maxCauses+5) + "end":                     maxCauses + 1,
	} {
		if got := inlineCauses([]string{"head", line, "tail"}); len(got) != parts+2 || strings.Join(got[1:len(got)-1], "") != line {
			t.Errorf("%.80q: %d parts", line, len(got)-2)
		}
	}
}

// The exception that a report ends with is read however many lines precede it.
func TestLongTraceback(t *testing.T) {
	frames := func(n int) []string {
		var out []string
		for range n {
			out = append(out, `  File "/app/orders/walk.py", line 12, in visit`, "    return visit(node.next)")
		}
		return out
	}
	head := []string{"Traceback (most recent call last):"}
	last := []string{`  File "/app/orders/repo.py", line 41, in find`, "    return session.execute(query)", "psycopg.OperationalError: database orders is starting up"}
	log := func(parts ...[]string) string {
		var b strings.Builder
		for _, p := range parts {
			for _, l := range p {
				b.WriteString(kubeletTime + l + "\n")
			}
		}
		return b.String()
	}
	for _, n := range []int{10, 198, 200, 250, 5000} {
		got, failures := failuresIn(log(head, frames(n), last))
		if len(failures) != 1 {
			t.Fatalf("%d frames: %d failures", n, len(failures))
		}
		d := failures[0].Detail
		if d.Exception != "psycopg.OperationalError" || d.File != "repo.py" || d.Line != 41 || d.Failure.Reported.Text != "database orders is starting up" ||
			d.Failure.Partial != (2*n+4 > maxReportLines) || got.Omitted != 0 {
			t.Errorf("%d frames: %+v", n, d)
		}
	}
	_, chained := failuresIn(log(head, frames(300), []string{"KeyError: 'region'", "", "During handling of the above exception, another exception occurred:", ""}, head, frames(300), last))
	if len(chained) != 1 || chained[0].Detail.Exception != "psycopg.OperationalError" || chained[0].Detail.File != "repo.py" || chained[0].Detail.Failure.Inner != "KeyError" {
		t.Errorf("a long chain: %+v", chained)
	}
	var java []string
	for range 1000 {
		java = append(java, "\tat com.example.Walk.visit(Walk.java:12)")
	}
	_, failures := failuresIn(log([]string{"com.example.StoreException: batch lost"}, java,
		[]string{"Caused by: java.net.ConnectException: Connection refused", "\tat java.net.Socket.connect(Socket.java:606)"}, java))
	if len(failures) != 1 || failures[0].Detail.Exception != "java.net.ConnectException" || failures[0].Detail.File != "Socket.java" || !failures[0].Detail.Failure.Partial {
		t.Errorf("a cause after 1,000 frames: %+v", failures)
	}
	// What one report keeps stays bounded.
	var r report
	for i := range 100000 {
		r.add(i, "Caused by: a.B: x", "Caused by: a.B: x")
	}
	if n := len(r.lines) + len(r.recent); n > maxReportLines+maxEndLines+aroundHead {
		t.Errorf("a report keeps %d lines", n)
	}
}
