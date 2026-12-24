category: insufficient

=== d-i-http-error-only
family: insufficient.status-only
runtime: java
title: Internal server error without a reason
kube: unready
abstain: yes
state: none
> 2026-12-21 00:00:00.000 ERROR [http-1] c.e.api.Errors : 500 Internal Server Error

=== d-i-null-message
family: insufficient.null-message
runtime: java
title: Exception without a message
abstain: yes
state: none
exception: IllegalStateException
next: Scheduler.java
> 2026-12-21 00:01:00.000 ERROR [main] c.e.job.Scheduler : Unexpected error
| java.lang.IllegalStateException
| 	at com.example.job.Scheduler.tick(Scheduler.java:88)

=== d-i-empty-log
family: insufficient.empty-log
runtime: go
title: The run printed nothing
abstain: yes
state: nolog
log app/previous

=== d-i-truncated-start
family: insufficient.truncated-trace
runtime: java
title: Only the tail of a stack trace was kept
abstain: yes
state: none
| 	at com.example.a.B.c(B.java:10)
| 	at com.example.a.D.e(D.java:11)
| 	at java.base/java.lang.Thread.run(Thread.java:1583)

=== d-i-exit-code-only
family: insufficient.exit-code-text
runtime: shell
title: A wrapper prints only the exit code
abstain: yes
state: none
| starting job
| job finished with exit code 1

=== d-i-see-docs
family: insufficient.documentation-only
runtime: node
title: Only a help link follows the error
abstain: yes
state: none
not-url: docs.example.com
> Error: An error occurred. See https://docs.example.com/errors for details.
|     at run (/app/index.js:3:9)

=== d-i-neg-healthy
family: control.healthy-java
runtime: java
title: Healthy start that names exception classes
kube: unready
negative: yes
abstain: yes
| 2026-12-21 00:10:00.000  INFO 1 --- [main] c.e.App : Starting App using Java 21 with PID 1
| 2026-12-21 00:10:01.000  INFO 1 --- [main] c.e.Retry : retryOn=[java.net.SocketTimeoutException, java.io.IOException]
| 2026-12-21 00:10:03.000  INFO 1 --- [main] c.e.App : Started App in 3.1 seconds

=== d-i-neg-metrics
family: control.error-counters
runtime: go
title: Counters and labels with error words
kube: unready
negative: yes
abstain: yes
| level=info msg="scrape" errors_total=0 failed=0 last_error=""
| level=info msg="error budget remaining" value=99.97
| level=info msg="registered handler" name=ErrorPage

=== d-i-neg-test-fixture
family: control.validation-example
runtime: python
title: A help text shows an example error
kube: unready
negative: yes
abstain: yes
| usage: importer [--strict]
|   --strict  stop with "ValueError: bad row" on the first malformed row
| INFO importer idle

=== d-i-neg-retry-ok
family: control.retry-success
runtime: python
title: Retries that end in success
kube: unready
negative: yes
abstain: yes
| 2026-12-21 00:20:00,000 WARNING sync attempt 1 failed: timed out, retrying in 2s
| 2026-12-21 00:20:02,000 WARNING sync attempt 2 failed: timed out, retrying in 4s
| 2026-12-21 00:20:06,000 INFO sync completed after 3 attempts

=== d-i-neg-error-page
family: control.served-errors
runtime: nginx
title: Access log with client errors
kube: unready
negative: yes
abstain: yes
| 10.1.0.4 - - [21/Dec/2026:00:21:00 +0000] "GET /missing HTTP/1.1" 404 153 "-" "curl/8.4"
| 10.1.0.4 - - [21/Dec/2026:00:21:02 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.31"

=== d-i-neg-ignored
family: control.explicitly-ignored
runtime: java
title: A failure the application ignores
kube: unready
negative: yes
abstain: yes
~ 2026-12-21 00:22:00.000 ERROR [main] c.e.Avatar : Failed to load avatar plugin, continuing without it
| 2026-12-21 00:22:01.000  INFO [main] c.e.App : serving

=== d-i-neg-graceful
family: control.graceful-shutdown
runtime: node
title: Graceful shutdown after SIGTERM
kube: unready
negative: yes
abstain: yes
| {"level":"info","msg":"SIGTERM received, draining connections"}
| {"level":"info","msg":"0 requests in flight, 0 errors"}
| {"level":"info","msg":"bye"}

=== d-i-neg-json-sample
family: control.informational-stack
runtime: java
title: A handled stack in an informational record
kube: unready
negative: yes
abstain: yes
| {"level":"info","msg":"replayed sample","exception":"java.lang.IllegalStateException: sample payload rejected\n\tat com.example.Diag.dump(Diag.java:3)"}
| {"level":"info","msg":"ready"}

=== d-i-neg-report-title
family: control.report-names
runtime: java
title: Report titles that read like failures
kube: unready
negative: yes
abstain: yes
| 2026-12-21 00:25:00.000  INFO [main] c.e.Rep : Generated report "Payment failure reasons Q4"
| 2026-12-21 00:25:01.000  INFO [main] c.e.Rep : Uploaded crash-statistics.csv

=== d-i-neg-reconnected-go
family: control.recovered-broker
variant-of: h15-recovered-node
runtime: go
title: Recovered broker connection, logfmt
kube: unready
negative: yes
abstain: yes
~ level=error msg="failed to connect broker" err="i/o timeout"
| level=info msg="broker reconnected after 2 attempts"
| level=info msg=consuming
