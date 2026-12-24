# Held out: see platform.inc.

=== h-i-oops
family: insufficient.apology
category: insufficient
runtime: node
title: An apology instead of a reason
abstain: yes
state: none
> Error: Oops, something went wrong
|     at main (/app/app.js:5:9)

=== h-i-signal-only
family: insufficient.signal-text
category: insufficient
runtime: shell
title: Only a termination word
abstain: yes
state: none
| worker booted
| Terminated

=== h-i-blank-error
family: insufficient.blank-error-field
category: insufficient
runtime: go
title: Error field is empty
abstain: yes
state: none
> {"level":"error","msg":"failed","error":""}

=== h-i-neg-audit
family: control.audit-trail
category: insufficient
runtime: java
title: Audit records about users who failed a login
kube: unready
negative: yes
abstain: yes
| 2026-12-22 04:00:00.000  INFO [http-1] c.e.audit.Trail : user u-1 entered a wrong password, attempt 1 of 5
| 2026-12-22 04:00:09.000  INFO [http-1] c.e.audit.Trail : user u-1 signed in

=== h-i-neg-chaos-doc
family: control.runbook-text
category: insufficient
runtime: go
title: A runbook excerpt in the start banner
kube: unready
negative: yes
abstain: yes
| level=info msg="runbook: if you see 'quorum lost' restart one member at a time"
| level=info msg="member joined" members=3

=== h-i-neg-failover
family: control.failover-succeeded
category: insufficient
runtime: python
title: Failover that worked
kube: unready
negative: yes
abstain: yes
~ 2026-12-22 04:10:00,000 ERROR store failed to reach primary store: timed out
| 2026-12-22 04:10:01,000 INFO store failover to secondary store succeeded

=== h-i-neg-tests
family: control.test-names
category: insufficient
runtime: node
title: Self-test names with failure words
kube: unready
negative: yes
abstain: yes
| {"level":"info","msg":"self-test: rejects expired token ... ok"}
| {"level":"info","msg":"self-test: fails on bad checksum ... ok"}

=== h-p-short-flag
family: privacy.short-flag
category: privacy
runtime: shell
title: Short password flags in a failed command
reason: exited with status 5|status 5
next: status|command
secret: Qw3rtyUi0p;m0ng0-P4ss
> ERROR command mongodump -u backup -p Qw3rtyUi0p --authToken m0ng0-P4ss exited with status 5

=== h-p-basic-header
family: privacy.basic-header
category: privacy
runtime: python
title: Basic credentials in a header dump
reason: gateway;route table
unfamiliar: yes
exception: GatewayRefused
next: gateway|route
secret: c3ZjOnMzY3IzdA==
> Traceback (most recent call last):
|   File "/app/gw.py", line 14, in call
|     raise GatewayRefused(msg)
| gw.GatewayRefused: gateway has no route table for this call (headers: {'Authorization': 'Basic c3ZjOnMzY3IzdA=='})

=== h-p-storage-key
family: privacy.storage-key
category: privacy
runtime: dotnet
title: Storage account key in the connection string
reason: queue;disabled
unfamiliar: yes
exception: QueueDisabledException
next: queue
secret: q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=
> Unhandled exception. Contoso.Queue.QueueDisabledException: queue billing-in is disabled by its owner (DefaultEndpointsProtocol=https;AccountName=exampleacct;AccountKey=q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=;EndpointSuffix=core.windows.net)
|    at Contoso.Queue.Reader.Open() in /src/Reader.cs:line 31

=== h-p-token-response
family: privacy.token-response
category: privacy
runtime: java
title: Token response echoed in the message
kube: unready
reason: audience list|audience;empty
unfamiliar: yes
exception: TokenShapeException
next: audience|token
secret: at-7f6e5d4c3b2a1908;rt-0a9b8c7d6e5f4a3b
> 2026-12-22 03:00:00.000 ERROR [main] c.e.tok.Exchange : Exchange stopped
| com.example.tok.TokenShapeException: audience list is empty in response {"access_token":"at-7f6e5d4c3b2a1908","refresh_token":"rt-0a9b8c7d6e5f4a3b","expires_in":3600}
| 	at com.example.tok.Exchange.read(Exchange.java:70)

=== h-p-phone-home
family: privacy.account-numbers
category: privacy
runtime: go
title: Cloud account number in the message
reason: budget;frozen
unfamiliar: yes
next: budget
secret: 482915073366
> {"level":"error","msg":"export stopped","error":"account 482915073366 has a frozen budget for service metering"}
