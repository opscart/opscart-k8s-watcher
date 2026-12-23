category: dependencies

=== r-d-dns
family: dependencies.name-resolution
runtime: node
title: A host name does not resolve
reason: ENOTFOUND;pricing.internal.test
subject: pricing.internal.test
settles: resolve|DNS|name
recovers: pricing|resolve|start
> Error: getaddrinfo ENOTFOUND pricing.internal.test
|     at GetAddrInfoReqWrap.onlookup [as oncomplete] (node:dns:109:26)
|     at async startPricing (/app/src/pricing.js:16:3)

=== r-d-refused
family: dependencies.connection-refused
operation: connect
runtime: go
title: A cache refuses the connection
reason: refused;6379
subject: cache.internal.test
settles: listening|accepting|port|running
recovers: cache|connect
avoid: password;firewall
> {"level":"fatal","ts":1766282400.1,"caller":"cache/open.go:28","msg":"failed to connect to cache","error":"dial tcp cache.internal.test:6379: connect: connection refused"}

=== r-d-topic
family: dependencies.topic-absent
operation: subscrib
runtime: java
title: A topic is absent on the broker
reason: topic;shipment-events
subject: shipment-events
settles: exist|deployed|created|compare|broker
recovers: subscrib|topic|shipment-events
avoid: deleted
> 2026-12-21 02:00:00.000 ERROR [main] c.l.sub.Listener : Failed to subscribe to topic
| com.logi.sub.TopicMissingException: topic shipment-events does not exist
| 	at com.logi.sub.Listener.subscribe(Listener.java:52)

=== r-d-slow-query
family: dependencies.deadline
runtime: python
title: A dependency does not answer in time
reason: catalog.internal.test;timed out
subject: catalog.internal.test
settles: reachable|latency|respond|answer|slow
recovers: catalog|refresh
avoid: increase
> Traceback (most recent call last):
|   File "/srv/web/catalog.py", line 41, in refresh_catalog
|     r = client.get(url, timeout=5)
| httpx.ReadTimeout: request to catalog.internal.test timed out after 5s

=== r-d-maintenance
family: dependencies.maintenance
runtime: node
title: A dependency reports its own maintenance
unfamiliar: yes
kube: unready
reason: tax engine;maintenance
subject: tax engine
settles: maintenance|still|status|state|ends|until
recovers: tax|rates|loadRates|UpstreamPaused
> UpstreamPaused: tax engine is in maintenance mode
|     at loadRates (/app/src/rates.js:30:11)

=== r-d-protocol
family: dependencies.protocol-version
operation: connect
runtime: java
title: Client and broker speak different protocol versions
unfamiliar: yes
reason: broker;protocol
subject: protocol|broker
settles: version|compare|support
recovers: broker|connect|protocol
> 2026-12-21 02:00:00.000 ERROR [main] c.m.bus.Client : Failed to connect to broker
| com.meridian.bus.HandshakeAborted: broker supports protocol version 3 but client requested version 5
| 	at com.meridian.bus.Handshake.negotiate(Handshake.java:88)
