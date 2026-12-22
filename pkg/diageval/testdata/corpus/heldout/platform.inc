# Held out: frozen before the engine changed (see ../../heldout.sha256).
# Do not tune the engine against these incidents.

=== h-k-quota-memory
family: kubernetes.insufficient-memory
category: kubernetes
runtime: none
title: No node has enough memory
kube: unsched-memory
kube-fact: scheduled
state: nolog

=== h-k-oom-with-app-error
family: kubernetes.oomkilled-with-active-error
category: kubernetes
runtime: java
title: OOMKilled run that also reports an unrelated application failure
kube: oom
kube-fact: OOMKilled
next: memory
| 2026-12-22 08:00:00.000  INFO [main] c.e.r.Render : rendering atlas sheet 12
> 2026-12-22 08:00:01.000 ERROR [main] c.e.r.Render : Failed to render LegendPanel: font pack Meridian is not installed
| 2026-12-22 08:00:09.000  INFO [main] c.e.r.Render : rendering atlas sheet 13

=== h-a-device-posture
family: identity.device-posture
category: authentication
runtime: go
title: Access broker rejects the device posture
reason: posture;attestation|stale
unfamiliar: yes
next: posture|attestation
> {"level":"error","ts":"2026-12-22T08:01:00Z","caller":"broker/session.go:71","msg":"session refused","error":"posture attestation for node group blue is stale by 6 days"}

=== h-a-nonce-replay
family: identity.nonce-reuse
category: authentication
runtime: java
title: Assertion nonce already used
kube: unready
reason: nonce;already
unfamiliar: yes
exception: NonceReplayException
next: nonce
> 2026-12-22 08:02:00.000 ERROR [http-2] c.e.fed.Federation : Assertion exchange stopped
| com.example.fed.NonceReplayException: assertion nonce was already presented by another replica
| 	at com.example.fed.Federation.exchange(Federation.java:104)

=== h-a-ssh-hostkey
family: identity.host-key-changed
category: authentication
runtime: python
title: SSH host key differs from the pinned one
reason: host key;does not match
exception: BadHostKeyException
dependency: sftp.example.net
next: host key
> Traceback (most recent call last):
|   File "/app/fetch.py", line 19, in pull
|     client.connect(host, username=user, pkey=key)
| paramiko.ssh_exception.BadHostKeyException: Host key for server 'sftp.example.net' does not match: got 'AAAA', expected 'BBBB'

=== h-a-tenant-suspended
family: identity.tenant-suspended
category: authentication
runtime: node
title: SaaS tenant suspended for billing
reason: suspended;invoice|billing
unfamiliar: yes
exception: WorkspaceSuspendedError
code: workspace_suspended
next: workspace|billing|invoice
> WorkspaceSuspendedError: workspace acme-lab is suspended: two invoices are overdue
|     at Client.request (/app/node_modules/crm-sdk/index.js:210:15)
|     at async main (/app/src/index.js:9:3) {
|   code: 'workspace_suspended'
| }

=== h-a-csr-pending
family: identity.certificate-pending
category: authentication
runtime: go
title: Node certificate request still unapproved
reason: signing request;approved|pending
unfamiliar: yes
next: signing request|certificate
> F1222 08:05:00.000000       1 agent.go:130] cannot obtain serving certificate: certificate signing request agent-7 is still pending approval

=== h-a-totp-window
family: identity.otp-window
category: authentication
runtime: python
title: One-time code outside its window
reason: one-time code;window
unfamiliar: yes
exception: OtpWindowError
next: one-time code|window|clock
> Traceback (most recent call last):
|   File "/app/bank/login.py", line 50, in login
|     raise OtpWindowError(msg)
| bank.login.OtpWindowError: one-time code was generated outside the accepted window of 30 seconds

=== h-n-bgp-peer
family: network.peering
category: networking
runtime: go
title: Routing peer rejects the session
reason: autonomous system|AS number;65010|mismatch
unfamiliar: yes
next: AS number|peer
> time="2026-12-22T08:10:00Z" level=error msg="peer session closed" error="peer 10.255.0.1 expects AS number 65010 and received 65011"

=== h-n-ip-exhausted
family: network.address-pool
category: networking
runtime: go
title: Address pool has no free address
reason: no free|exhausted;pool
unfamiliar: yes
operation: allocat|assign
next: pool|address
> {"level":"error","logger":"ipam","msg":"unable to assign address","error":"pool edge-pool has no free addresses left in 10.60.0.0/28"}

=== h-n-http2-goaway
family: network.stream-goaway
category: networking
runtime: java
title: Server ends all streams
kube: unready
reason: goaway|enhance_your_calm;too_many_pings|pings
unfamiliar: yes
exception: StatusRuntimeException
next: ping|keepalive
> 2026-12-22 08:12:00.000 ERROR [grpc-1] c.e.quote.QuoteStream : Quote stream closed
| io.grpc.StatusRuntimeException: RESOURCE_EXHAUSTED: Bandwidth exhausted HTTP/2 error code: ENHANCE_YOUR_CALM Received Goaway too_many_pings
| 	at io.grpc.Status.asRuntimeException(Status.java:537)
| 	at com.example.quote.QuoteStream.next(QuoteStream.java:44)

=== h-n-mqtt-refused
family: network.mqtt-client-id
category: networking
runtime: python
title: Broker rejects the client identifier
reason: client identifier;rejected|not valid|not allowed
unfamiliar: yes
next: identifier
> 2026-12-22 08:13:00,000 CRITICAL telemetry.bridge bridge halted: broker rejected client identifier edge/17: identifiers may not contain a slash

=== h-n-ipv6-family
family: network.address-family
category: networking
runtime: node
title: Address family is not supported
reason: address family not supported
code: EAFNOSUPPORT
operation: listen
next: address|ipv6
> Error: listen EAFNOSUPPORT: address family not supported :::3000
|     at Server.setupListenHandle [as _listen2] (node:net:1800:21) {
|   code: 'EAFNOSUPPORT',
|   errno: -97,
|   syscall: 'listen',
|   address: '::',
|   port: 3000
| }
