# Held out: see platform.inc.

=== h-r-stack-overflow
family: runtime.recursion
category: runtime
runtime: python
title: Recursion limit reached
reason: maximum recursion depth
exception: RecursionError
next: tree.py|recursion
> Traceback (most recent call last):
|   File "/app/tree.py", line 12, in walk
|     walk(node.next)
|   File "/app/tree.py", line 12, in walk
|     walk(node.next)
|   [Previous line repeated 994 more times]
| RecursionError: maximum recursion depth exceeded

=== h-r-elixir
family: runtime.elixir-exit
category: runtime
runtime: elixir
title: BEAM application fails to start
reason: playlist;codec table
unfamiliar: yes
next: playlist|codec
> ** (Mix) Could not start application radio: Radio.Application.start(:normal, []) returned an error: playlist night-shift refers to codec table v2 which was removed

=== h-r-go-slice
family: runtime.index-range
category: runtime
runtime: go
title: Index out of range
reason: index out of range
next: matrix.go
> panic: runtime error: index out of range [5] with length 5
|
| goroutine 22 [running]:
| example.com/calc/matrix.Row(...)
| 	/src/matrix/matrix.go:88
| main.main()
| 	/src/main.go:31 +0x1a

=== h-r-java-enum
family: runtime.enum-constant
category: runtime
runtime: java
title: Unknown enum constant
kube: unready
reason: no enum constant;PartialRefund|OrderState
exception: IllegalArgumentException
next: OrderState|enum|constant
> 2026-12-22 07:00:00.000 ERROR [consumer-3] c.e.order.StateListener : Listener stopped
| java.lang.IllegalArgumentException: No enum constant com.example.order.OrderState.PartialRefund
| 	at java.base/java.lang.Enum.valueOf(Enum.java:293)
| 	at com.example.order.StateListener.on(StateListener.java:36)

=== h-r-native-lib
family: runtime.native-library
category: runtime
runtime: python
title: Shared library missing from the image
reason: libgomp.so.1;cannot open shared object
exception: ImportError
next: libgomp
> Traceback (most recent call last):
|   File "/app/train.py", line 3, in <module>
|     import lightgbm
| ImportError: libgomp.so.1: cannot open shared object file: No such file or directory

=== h-r-dotnet-di
family: runtime.service-unregistered
category: runtime
runtime: dotnet
title: Service not registered for injection
reason: IPriceFeed;unable to resolve
exception: InvalidOperationException
operation: activat|resolv
next: IPriceFeed
> Unhandled exception. System.InvalidOperationException: Unable to resolve service for type 'Contoso.Pricing.IPriceFeed' while attempting to activate 'Contoso.Pricing.Worker'.
|    at Microsoft.Extensions.DependencyInjection.ActivatorUtilities.GetService(IServiceProvider sp, Type type)
|    at Contoso.Pricing.Program.Main(String[] args) in /src/Program.cs:line 14

=== h-d-mysql-packet
family: database.packet-size
category: database-messaging
runtime: node
title: Packet larger than the server accepts
kube: unready
reason: packet;max_allowed_packet|bigger
unfamiliar: yes
code: ER_NET_PACKET_TOO_LARGE
next: packet
> Error: Got a packet bigger than 'max_allowed_packet' bytes
|     at Packet.asError (/app/node_modules/mysql2/lib/packets/packet.js:728:17) {
|   code: 'ER_NET_PACKET_TOO_LARGE',
|   errno: 1153,
|   sqlState: '08S01'
| }

=== h-d-pg-extension
family: database.extension-missing
category: database-messaging
runtime: python
title: Database extension is not installed
reason: extension;pgvector|vector
exception: FeatureNotSupported
next: extension|vector
> Traceback (most recent call last):
|   File "/app/migrate.py", line 27, in upgrade
|     cur.execute("CREATE EXTENSION vector")
| psycopg.errors.FeatureNotSupported: extension "vector" is not available

=== h-d-clickhouse-parts
family: database.merge-backlog
category: database-messaging
runtime: go
title: Too many parts to merge
kube: unready
reason: too many parts;merges
unfamiliar: yes
code: 252
operation: insert|flush
next: parts|merge
> {"level":"error","msg":"flush batch failed","error":"code: 252, message: Too many parts (300). Merges are processing significantly slower than inserts"}

=== h-d-pulsar-fenced
family: messaging.producer-fenced
category: database-messaging
runtime: java
title: Producer fenced by a newer one
kube: unready
reason: producer;fenced|newer epoch
unfamiliar: yes
exception: ProducerFencedException
next: producer
> 2026-12-22 07:10:00.000 ERROR [tx-1] c.e.pay.OutboxRelay : Outbox relay stopped
| org.apache.pulsar.client.api.PulsarClientException$ProducerFencedException: producer outbox-1 was fenced by a producer with a newer epoch
| 	at com.example.pay.OutboxRelay.flush(OutboxRelay.java:83)

=== h-d-sqs-visibility
family: messaging.receipt-expired
category: database-messaging
runtime: python
title: Receipt handle no longer valid
kube: unready
reason: receipt handle;expired|invalid
exception: ClientError
code: ReceiptHandleIsInvalid
operation: ChangeMessageVisibility
next: receipt handle|visibility
> Traceback (most recent call last):
|   File "/app/worker.py", line 66, in extend
| botocore.exceptions.ClientError: An error occurred (ReceiptHandleIsInvalid) when calling the ChangeMessageVisibility operation: The receipt handle has expired

=== h-d-neo4j-bookmark
family: database.causal-bookmark
category: database-messaging
runtime: java
title: Causal bookmark never arrives
kube: unready
reason: bookmark;up to
unfamiliar: yes
exception: TransientException
next: bookmark
> 2026-12-22 07:12:00.000 ERROR [main] c.e.graph.Paths : Path query stopped
| org.neo4j.driver.exceptions.TransientException: Database graph not up to the requested bookmark: 4182. Latest transaction ID is 4170
| 	at com.example.graph.Paths.find(Paths.java:58)

=== h-c-toml-dup
family: config.duplicate-key
category: configuration
runtime: rust
title: Duplicate key in TOML
reason: duplicate key;workers
unfamiliar: yes
next: workers|duplicate
> Error: TOML parse error at line 9, column 1: duplicate key `workers` in table `server`

=== h-c-cron-syntax
family: config.cron-expression
category: configuration
runtime: java
title: Cron expression with the wrong number of fields
reason: cron expression;6 fields
unfamiliar: yes
exception: IllegalArgumentException
next: cron
> 2026-12-22 07:20:00.000 ERROR 1 --- [           main] o.s.boot.SpringApplication               : Application run failed
| org.springframework.beans.factory.BeanCreationException: Error creating bean with name 'nightlyJob': Invocation of init method failed
| 	at org.springframework.beans.factory.annotation.InitDestroyAnnotationBeanPostProcessor.postProcessBeforeInitialization(InitDestroyAnnotationBeanPostProcessor.java:160)
| Caused by: java.lang.IllegalArgumentException: Cron expression must consist of 6 fields (found 5 in "0 3 * * *")
| 	at org.springframework.scheduling.support.CronExpression.parse(CronExpression.java:201)

=== h-c-license-file
family: config.licence-host
category: configuration
runtime: cpp
title: Licence file bound to another host
reason: licence|license;host
unfamiliar: yes
next: licence|license|host
> [FATAL] solver: license file /opt/solver/key.lic is bound to host solver-old

=== h-c-region-value
family: config.unsupported-region
category: configuration
runtime: node
title: Region value is not supported
reason: region;mars-1|not supported
exception: ConfigurationError
next: region
> {"level":"fatal","msg":"bootstrap failed","err":{"type":"ConfigurationError","message":"region mars-1 is not supported by plan TEAM","stack":"ConfigurationError: region mars-1 is not supported by plan TEAM\n    at pick (/app/region.js:12:9)"}}

=== h-c-migration-order
family: config.plugin-order
category: configuration
runtime: ruby
title: Plugins loaded in an unsupported order
reason: plugin;before
unfamiliar: yes
next: plugin
> 2026-12-22 07:25:00 +0000 [error]: config error file="/etc/collector.conf" error_class=Collector::OrderError error="plugin geoip must be listed before plugin enrich"

=== h-u-crew-hours
family: business.duty-limit
category: business
runtime: java
title: Crew duty limit
reason: duty;hours|limit
unfamiliar: yes
exception: DutyLimitReached
next: duty|crew
> 2026-12-22 06:00:00.000 ERROR [main] c.e.air.Roster : Roster publication stopped
| com.example.air.DutyLimitReached: crew LX-7 would exceed its duty limit of 60 hours in week 52
| 	at com.example.air.Roster.publish(Roster.java:120)

=== h-u-cold-chain
family: business.cold-chain
category: business
runtime: python
title: Cold chain broken
reason: shipment;temperature|8 degrees
unfamiliar: yes
exception: ColdChainBroken
next: shipment|temperature|cold
> Traceback (most recent call last):
|   File "/app/qa/release.py", line 31, in release
|     raise ColdChainBroken(lot)
| qa.release.ColdChainBroken: shipment VAX-31 spent 95 minutes above 8 degrees

=== h-u-exam-seat
family: business.seating
category: business
runtime: dotnet
title: Venue capacity
reason: venue;capacity|seats
unfamiliar: yes
exception: VenueCapacityException
next: venue|seat|capacity
> fail: Uni.Exams.Allocator[0]
|       Allocation stopped
|       Uni.Exams.VenueCapacityException: venue North Hall offers 180 seats for 212 candidates
|          at Uni.Exams.Allocator.Allocate(Exam e) in /src/Allocator.cs:line 40

=== h-u-embargo
family: business.embargo
category: business
runtime: node
title: Publication embargo
reason: embargo;until
unfamiliar: yes
next: embargo
> {"level":"error","service":"newsdesk","message":"publish job stopped","error":"story 7781 is under embargo until 2026-12-24"}

=== h-u-french
family: business.stock-french
category: business
runtime: java
title: French-language business failure
reason: lot;périmé
unfamiliar: yes
exception: LotPerimeException
next: lot
> 2026-12-22 06:10:00.000 ERROR [main] f.e.pharma.Sorties : Sortie de stock interrompue
| fr.exemple.pharma.LotPerimeException: le lot 55-B est périmé depuis le 30 novembre
| 	at fr.exemple.pharma.Sorties.valider(Sorties.java:48)

=== h-u-genome
family: business.reference-build
category: business
runtime: go
title: Reference build mismatch
reason: reference build;GRCh38|GRCh37
unfamiliar: yes
next: reference build|sample
> level=fatal msg="alignment stopped" sample=S-19 cause="sample uses reference build GRCh37 but the index was made for GRCh38"

=== h-u-auction
family: business.auction-closed
category: business
runtime: php
title: Bid after the auction closed
kube: unready
reason: lot 17;closed
unfamiliar: yes
next: lot|auction
> [2026-12-22 06:15:00] production.ERROR: Bid import stopped: lot 17 closed at 18:00 and accepts no further bids

=== h-u-water-level
family: business.interlock
category: business
runtime: plc
title: Interlock message in plain text
reason: interlock;reservoir
unfamiliar: yes
next: interlock|reservoir
> ERROR: pump start inhibited: interlock IL-4 is open because reservoir B is below minimum level

=== h-m-config-then-timeouts
family: multiple.cause-before-symptoms
category: multiple
runtime: go
title: One stated cause, then follow-up timeouts
reason: leader election;namespace|lease
unfamiliar: yes
next: lease|leader
> {"level":"error","ts":"2026-12-22T05:00:00Z","msg":"controller stopped","error":"leader election lost: lease ctl-lock was taken over by replica 2"}
| {"level":"warn","ts":"2026-12-22T05:00:01Z","msg":"cache sync timed out"}
| {"level":"warn","ts":"2026-12-22T05:00:02Z","msg":"cache sync timed out"}

=== h-m-recovered-db-then-business
family: multiple.recovered-database
category: multiple
runtime: java
title: Recovered database, then a business stop
reason: price floor;approval
unfamiliar: yes
exception: PriceFloorException
next: price floor|approval
~ 2026-12-22 05:10:00.000 ERROR [main] c.e.db.Pool : Failed to connect CatalogDatabase: connection refused
| 2026-12-22 05:10:05.000  INFO [main] c.e.db.Pool : Reconnected to catalog database
> 2026-12-22 05:10:09.000 ERROR [main] c.e.price.Publisher : Price publication stopped
| com.example.price.PriceFloorException: price floor for SKU 77 needs a second approval
| 	at com.example.price.Publisher.run(Publisher.java:66)

=== h-m-python-context
family: multiple.python-during-handling
category: multiple
runtime: python
title: A second failure while handling the first
reason: ledger file;page 12|corrupt
unfamiliar: yes
exception: LedgerPageError
next: ledger|page
> Traceback (most recent call last):
|   File "/app/ledger.py", line 10, in read
|     return pages[12]
| ledger.LedgerPageError: ledger file L-7 is corrupt at page 12
|
| During handling of the above exception, another exception occurred:
|
| Traceback (most recent call last):
|   File "/app/main.py", line 25, in <module>
|     notify()
|   File "/app/notify.py", line 8, in notify
|     smtp.send()
| ConnectionRefusedError: [Errno 111] Connection refused
