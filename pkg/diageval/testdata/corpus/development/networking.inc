category: networking

=== d-n-reset
family: network.connection-reset
runtime: java
title: Peer resets the connection
kube: unready
reason: connection reset
exception: SocketException
operation: send|read
dependency: pricing.example.internal
next: pricing.example.internal|connection
> 2026-12-21 06:00:00.000 ERROR [http-nio-8080-exec-1] c.e.price.PricingClient : Failed to read PriceBook from https://pricing.example.internal/v2/books
| java.net.SocketException: Connection reset
| 	at java.base/sun.nio.ch.NioSocketImpl.implRead(NioSocketImpl.java:328)
| 	at com.example.price.PricingClient.fetch(PricingClient.java:63)

=== d-n-proxy-407
family: network.proxy-authentication
runtime: python
title: Egress proxy wants authentication
reason: 407;proxy authentication
exception: ProxyError
next: proxy
> Traceback (most recent call last):
|   File "/app/feed.py", line 12, in <module>
|     r = requests.get(FEED)
| requests.exceptions.ProxyError: HTTPSConnectionPool(host='feeds.example.com', port=443): Max retries exceeded with url: /daily.csv (Caused by ProxyError('Unable to connect to proxy', OSError('Tunnel connection failed: 407 Proxy Authentication Required')))

=== d-n-hostname-mismatch
family: network.certificate-name
runtime: node
title: Certificate does not cover the host name
reason: altnames|hostname/ip;orders.example.internal
code: ERR_TLS_CERT_ALTNAME_INVALID
next: certificate|host
> node:internal/process/promises:289
|             triggerUncaughtException(err, true /* fromPromise */);
|             ^
|
> Error [ERR_TLS_CERT_ALTNAME_INVALID]: Hostname/IP does not match certificate's altnames: Host: orders.example.internal. is not in the cert's altnames: DNS:*.example.net
|     at Object.checkServerIdentity (node:tls:337:12)
|     at TLSSocket.onConnectSecure (node:_tls_wrap:1674:27) {
|   code: 'ERR_TLS_CERT_ALTNAME_INVALID',
|   reason: "Host: orders.example.internal. is not in the cert's altnames: DNS:*.example.net"
| }

=== d-n-unknown-ca
family: network.unknown-authority
runtime: go
title: Server certificate signed by an unknown authority
reason: certificate signed by unknown authority
operation: get|fetch
dependency: artifacts.example.internal
next: certificate|authority
> time="2026-12-21T06:10:00Z" level=fatal msg="cannot fetch policy bundle" error="Get \"https://artifacts.example.internal/policy.tgz\": tls: failed to verify certificate: x509: certificate signed by unknown authority"

=== d-n-pkix
family: network.unknown-authority
variant-of: d-n-unknown-ca
runtime: java
title: Server certificate signed by an unknown authority, JVM wording
reason: certification path;requested target
exception: SunCertPathBuilderException
next: certificate|trust
> 2026-12-21 06:11:00.000 ERROR [main] c.e.policy.BundleLoader : Policy bundle download failed
| javax.net.ssl.SSLHandshakeException: PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target
| 	at java.base/sun.security.ssl.Alert.createSSLException(Alert.java:131)
| Caused by: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target
| 	at java.base/sun.security.provider.certpath.SunCertPathBuilder.build(SunCertPathBuilder.java:141)

=== d-n-grpc-deadline
family: network.deadline
runtime: go
title: RPC deadline exceeded
kube: unready
reason: deadline exceeded
operation: reserve|list
dependency: inventory
next: timeout|reachable
> 2026-12-21T06:20:00.000Z	ERROR	stock/client.go:88	reserve stock failed	{"dependency": "inventory", "error": "rpc error: code = DeadlineExceeded desc = context deadline exceeded"}

=== d-n-no-route
family: network.no-route
runtime: java
title: No route to host
reason: no route to host
exception: NoRouteToHostException
dependency: 10.40.7.21
next: 10.40.7.21|network|route|reachable
> 2026-12-21 06:21:00.000 ERROR [main] c.e.mq.BrokerLink : Broker link down, giving up on 10.40.7.21:61616
| java.net.NoRouteToHostException: No route to host
| 	at java.base/sun.nio.ch.Net.pollConnect(Native Method)
| 	at com.example.mq.BrokerLink.open(BrokerLink.java:29)

=== d-n-dns-temp
family: network.dns-temporary
runtime: python
title: Temporary failure in name resolution
reason: name resolution;temporary failure
exception: gaierror|ConnectionError
next: resolv|dns
> Traceback (most recent call last):
|   File "/app/sync.py", line 40, in connect
|     sock = socket.create_connection((host, 5671))
| socket.gaierror: [Errno -3] Temporary failure in name resolution

=== d-n-upstream-502
family: network.upstream-502
runtime: node
title: Upstream answers with 502
kube: unready
reason: 502;geocoder
operation: geocod|look
next: geocoder
> {"level":50,"time":1766300400000,"pid":1,"name":"address-api","msg":"address lookup failed: upstream geocoder answered 502 Bad Gateway after 3 attempts"}

=== d-n-mtu-handshake
family: network.handshake-eof
runtime: go
title: Handshake ends early
reason: eof;handshake|tls
unfamiliar: yes
operation: connect|dial
next: tls|handshake
> E1221 06:30:00.000000       1 main.go:91] "Unable to connect to control plane" err="tls handshake with control.example.internal:9443: unexpected EOF"

=== d-n-ws-close
family: network.websocket-policy
runtime: dotnet
title: Server closes the socket for a policy violation
reason: policy violation|1008;stream quota
unfamiliar: yes
exception: WebSocketException
next: quota|stream
> Unhandled exception. System.Net.WebSockets.WebSocketException (0x80004005): The remote party closed the connection with status 1008: stream quota for plan BASIC reached
|    at Contoso.Ticker.Feed.ReadAsync(CancellationToken token) in /src/Feed.cs:line 61

=== d-n-rate-limit
family: network.rate-limited
runtime: python
title: Provider rate limit
kube: unready
reason: 429;too many requests|rate limit
exception: HTTPStatusError
dependency: api.example.com
next: rate|limit|request
> 2026-12-21 06:33:00 ERROR worker.sync sync cycle failed
| Traceback (most recent call last):
|   File "/app/worker/sync.py", line 18, in cycle
|     resp.raise_for_status()
| httpx.HTTPStatusError: Client error '429 Too Many Requests' for url 'https://api.example.com/v1/contacts'
| For more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/429
not-url: developer.mozilla.org

=== d-n-refused-klog
family: network.connection-refused
variant-of: e16-conn-refused
runtime: go
title: Connection refused, klog text
reason: refused;10.0.12.7
operation: dial|connect
dependency: 10.0.12.7
next: 10.0.12.7|accepting connections
> F1221 06:35:00.000000       1 cache.go:33] failed to connect to cache: dial tcp 10.0.12.7:6379: connect: connection refused

=== d-n-smtp-relay
family: network.smtp-relay-denied
runtime: java
title: Mail relay refuses the sender
kube: unready
reason: relay;denied|not permitted|5.7.1
exception: SMTPSendFailedException
next: relay|sender|mail
> 2026-12-21 06:36:00.000 ERROR [mail-1] c.e.mail.Mailer : Statement mail not sent
| com.sun.mail.smtp.SMTPSendFailedException: 550 5.7.1 Relaying denied for sender domain statements.example.net
| 	at com.sun.mail.smtp.SMTPTransport.issueSendCommand(SMTPTransport.java:2374)

=== d-n-socket-perm
family: network.privileged-port
runtime: python
title: Binding a privileged port is refused
reason: permission denied
exception: PermissionError
operation: bind
next: permission|port
> Traceback (most recent call last):
|   File "/app/server.py", line 9, in <module>
|     s.bind(("", 80))
| PermissionError: [Errno 13] Permission denied
