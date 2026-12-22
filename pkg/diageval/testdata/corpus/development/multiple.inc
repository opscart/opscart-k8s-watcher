category: multiple

=== d-m-retry-storm
family: multiple.retry-then-abort
runtime: java
title: Retries precede the abort that names the cause
reason: rate card;not published|no published
unfamiliar: yes
exception: RateCardUnavailableException
next: rate card
| 2026-12-21 01:00:00.000  WARN [main] c.e.rate.RateClient : attempt 1 failed: connect timed out, retrying
| 2026-12-21 01:00:02.000  WARN [main] c.e.rate.RateClient : attempt 2 failed: connect timed out, retrying
| 2026-12-21 01:00:04.000  INFO [main] c.e.rate.RateClient : connected on attempt 3
> 2026-12-21 01:00:05.000 ERROR [main] c.e.rate.RateBoot : Start aborted
| com.example.rate.RateCardUnavailableException: no published rate card covers region APAC for 2026-12
| 	at com.example.rate.RateBoot.load(RateBoot.java:41)

=== d-m-shutdown-noise
family: multiple.shutdown-noise
runtime: go
title: Shutdown errors follow the fatal cause
reason: shard map;epoch
unfamiliar: yes
next: shard|epoch
> {"level":"error","ts":"2026-12-21T01:10:00Z","msg":"node leaving cluster","error":"shard map epoch 17 is behind cluster epoch 19"}
| {"level":"error","ts":"2026-12-21T01:10:01Z","msg":"failed to flush metrics while shutting down","error":"context canceled"}
| {"level":"error","ts":"2026-12-21T01:10:01Z","msg":"failed to close listener while shutting down","error":"use of closed network connection"}

=== d-m-two-independent
family: multiple.two-active
runtime: python
title: Two independent active failures
kube: unready
competing: yes
reason: thumbnail|codec;avif|codec
next: avif|codec
> 2026-12-21 01:20:00,000 ERROR media.thumbs cannot render thumbnail: codec avif is not built into this image
> 2026-12-21 01:20:01,000 ERROR media.search cannot refresh index: alias media-live points to two indices

=== d-m-recovered-then-real
family: multiple.recovered-then-active
runtime: node
title: A recovered failure and an active one
reason: price list;currency
unfamiliar: yes
next: price list|currency
~ {"level":"error","time":"2026-12-21T01:30:00Z","msg":"failed to connect redis: ECONNREFUSED 10.3.0.4:6379"}
| {"level":"info","time":"2026-12-21T01:30:03Z","msg":"redis connected after 3 attempts"}
> {"level":"fatal","time":"2026-12-21T01:30:05Z","msg":"cannot start checkout","err":{"type":"PriceListError","message":"price list EU-2 mixes currency codes EUR and SEK","stack":"PriceListError: price list EU-2 mixes currency codes EUR and SEK\n    at check (/app/prices.js:20:9)"}}

=== d-m-wrapped-chain
family: multiple.deep-wrapping
runtime: java
title: Five wrappers around one stated reason
reason: ledger account;not mapped|no mapping
unfamiliar: yes
exception: AccountMappingException
next: ledger account|mapping|mapped
> 2026-12-21 01:40:00.000 ERROR 1 --- [           main] o.s.boot.SpringApplication               : Application run failed
| org.springframework.context.ApplicationContextException: Failed to start bean 'postingLifecycle'
| 	at org.springframework.context.support.DefaultLifecycleProcessor.doStart(DefaultLifecycleProcessor.java:288)
| Caused by: java.lang.IllegalStateException: Lifecycle start failed
| 	at com.example.gl.PostingLifecycle.start(PostingLifecycle.java:33)
| Caused by: java.util.concurrent.CompletionException: com.example.gl.PostingInitException: posting engine init failed
| 	at java.base/java.util.concurrent.CompletableFuture.encodeThrowable(CompletableFuture.java:332)
| Caused by: com.example.gl.PostingInitException: posting engine init failed
| 	at com.example.gl.PostingEngine.init(PostingEngine.java:58)
| Caused by: com.example.gl.AccountMappingException: ledger account 4410-EU has no mapping in chart CH-2027
| 	at com.example.gl.ChartOfAccounts.map(ChartOfAccounts.java:97)
| 	... 24 more

=== d-m-warn-then-fatal
family: multiple.many-warnings
runtime: go
title: Loud warnings before one fatal line
reason: peer list;empty
next: peer
| W1221 01:50:00.000000       1 flags.go:10] flag --v1-compat is deprecated and will be removed
| W1221 01:50:00.000000       1 flags.go:10] flag --legacy-auth is deprecated and will be removed
| W1221 01:50:00.100000       1 cpu.go:44] running with fewer than 2 CPUs
| E1221 01:50:01.000000       1 metrics.go:21] "metrics endpoint disabled, continuing" err="no token"
> F1221 01:50:02.000000       1 mesh.go:77] cannot join mesh: peer list is empty

=== d-m-historical-replay
family: multiple.historical-report
runtime: java
title: A replayed old failure and a current one
reason: archive;encrypted with|key generation
unfamiliar: yes
exception: ArchiveKeyMismatchException
next: archive|key
~ 2026-12-21 01:55:00.000  INFO [main] c.e.arc.Replay : previous run failed with: com.example.arc.ArchiveMissingException: archive 2026-11 missing
| 2026-12-21 01:55:01.000  INFO [main] c.e.arc.Replay : archive 2026-11 restored
> 2026-12-21 01:55:09.000 ERROR [main] c.e.arc.Replay : Replay stopped
| com.example.arc.ArchiveKeyMismatchException: archive 2026-12 was encrypted with key generation 3 and generation 5 is mounted
| 	at com.example.arc.Reader.open(Reader.java:81)

=== d-m-repeat-and-rare
family: multiple.repeated-noise
runtime: python
title: A repeated handled error and one uncaught failure
reason: model;input shape|features
exception: ValueError
next: score.py|feature|model
| 2026-12-21 02:00:00,000 ERROR app.metrics push failed, ignoring: pushgateway not reachable
| 2026-12-21 02:00:10,000 ERROR app.metrics push failed, ignoring: pushgateway not reachable
| 2026-12-21 02:00:20,000 ERROR app.metrics push failed, ignoring: pushgateway not reachable
> Traceback (most recent call last):
|   File "/app/score.py", line 77, in score
|     return model.predict(x)
| ValueError: model expects 42 features but the request matrix has 40

=== d-m-sidecar-noise
family: multiple.sidecar-noise
runtime: java
title: The healthy sidecar logs errors of its own
kube: mesh
target: app/previous
reason: ferry schedule;overlap
unfamiliar: yes
exception: ScheduleOverlapException
next: ferry|schedule|overlap
log istio-proxy/current
| 2026-12-21T02:05:00.000000Z	error	envoy upstream connect error or disconnect/reset before headers
| 2026-12-21T02:05:10.000000Z	info	Envoy proxy is ready
log app/previous
> 2026-12-21 02:06:00.000 ERROR [main] c.e.ferry.Planner : Planner stopped
| com.example.ferry.ScheduleOverlapException: ferry schedule W52 has overlapping crews on vessel 9
| 	at com.example.ferry.Planner.verify(Planner.java:63)

=== d-m-interleaved
family: multiple.interleaved-threads
runtime: java
title: Two threads interleave their records
reason: coupon;stackable|combined
unfamiliar: yes
exception: CouponRuleException
next: coupon
| 2026-12-21 02:10:00.000  INFO [worker-1] c.e.promo.Engine : evaluating basket 9001
> 2026-12-21 02:10:00.010 ERROR [worker-2] c.e.promo.Engine : Basket evaluation stopped
| com.example.promo.CouponRuleException: coupon SPRING cannot be combined with coupon MEMBER
| 	at com.example.promo.Rules.check(Rules.java:45)
| 2026-12-21 02:10:00.011  INFO [worker-1] c.e.promo.Engine : basket 9001 priced
| 2026-12-21 02:10:00.020  INFO [worker-3] c.e.promo.Engine : evaluating basket 9003
