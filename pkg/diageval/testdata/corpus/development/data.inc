category: database-messaging

=== d-d-lock-timeout
family: database.lock-timeout
runtime: java
title: Lock wait timeout
kube: unready
reason: lock wait timeout
exception: MySQLTransactionRollbackException
operation: updat|commit|save
next: lock|transaction
> 2026-12-21 04:00:00.000 ERROR [batch-2] c.e.stock.StockWriter : Failed to update StockLevels
| com.mysql.cj.jdbc.exceptions.MySQLTransactionRollbackException: Lock wait timeout exceeded; try restarting transaction
| 	at com.mysql.cj.jdbc.exceptions.SQLError.createSQLException(SQLError.java:124)
| 	at com.example.stock.StockWriter.flush(StockWriter.java:90)

=== d-d-deadlock
family: database.deadlock
runtime: python
title: PostgreSQL deadlock
kube: unready
reason: deadlock detected
unfamiliar: yes
exception: DeadlockDetected
next: deadlock|transaction|lock
> Traceback (most recent call last):
|   File "/app/ledger/post.py", line 61, in post
|     cur.execute(SQL, row)
| psycopg2.errors.DeadlockDetected: deadlock detected
| DETAIL:  Process 412 waits for ShareLock on transaction 99120; blocked by process 409.
| HINT:  See server log for query details.

=== d-d-column-missing
family: database.column-missing
runtime: node
title: Column does not exist
reason: loyalty_tier;does not exist
code: 42703
next: loyalty_tier
> error: column "loyalty_tier" does not exist
|     at Parser.parseErrorMessage (/app/node_modules/pg-protocol/dist/parser.js:283:98)
|     at /app/src/customers.js:19:20 {
|   length: 112,
|   severity: 'ERROR',
|   code: '42703',
|   position: '8'
| }

=== d-d-not-null
family: database.constraint
runtime: java
title: Constraint violation on import
reason: null value in column;tax_region
exception: PSQLException
next: tax_region
> 2026-12-21 04:05:00.000 ERROR [main] c.e.seed.SeedRunner : Seeding aborted
| org.springframework.dao.DataIntegrityViolationException: could not execute statement
| 	at org.springframework.orm.jpa.vendor.HibernateJpaDialect.convertHibernateAccessException(HibernateJpaDialect.java:269)
| Caused by: org.postgresql.util.PSQLException: ERROR: null value in column "tax_region" of relation "shops" violates not-null constraint
| 	at org.postgresql.core.v3.QueryExecutorImpl.receiveErrorResponse(QueryExecutorImpl.java:2725)

=== d-d-readonly-replica
family: database.read-only
runtime: go
title: Write sent to a read-only replica
reason: read-only transaction
unfamiliar: yes
code: 25006
operation: insert|save
next: read-only|replica|primary
> {"time":"2026-12-21T04:06:00Z","level":"ERROR","msg":"save session failed","err":"ERROR: cannot execute INSERT in a read-only transaction (SQLSTATE 25006)"}
| {"time":"2026-12-21T04:06:00Z","level":"INFO","msg":"exiting"}

=== d-d-disk-full
family: database.disk-full
runtime: python
title: Storage volume is full
reason: no space left on device
exception: DiskFull|OperationalError
next: space|disk|quota|limit
> Traceback (most recent call last):
|   File "/app/etl/stage.py", line 74, in copy
|     cur.copy_expert(COPY, fh)
| psycopg2.errors.DiskFull: could not extend file "base/16401/24576": No space left on device

=== d-d-redis-loading
family: database.warming-up
runtime: python
title: Cache still loading its dataset
kube: unready
reason: loading;dataset in memory
unfamiliar: yes
exception: BusyLoadingError
next: redis|loading
> Traceback (most recent call last):
|   File "/app/session.py", line 9, in ping
|     r.ping()
| redis.exceptions.BusyLoadingError: Redis is loading the dataset in memory

=== d-d-redis-moved
family: database.cluster-redirect
runtime: node
title: Client is not cluster-aware
reason: moved;slot|10.8.0.14
unfamiliar: yes
exception: ReplyError
next: cluster|10.8.0.14
> ReplyError: MOVED 3999 10.8.0.14:6379
|     at parseError (/app/node_modules/redis-parser/lib/parser.js:179:12)
|     at parseType (/app/node_modules/redis-parser/lib/parser.js:302:14)

=== d-d-kafka-coordinator
family: messaging.rebalance
runtime: java
title: Consumer removed from its group
kube: unready
reason: rebalanced;poll|partitions
unfamiliar: yes
exception: CommitFailedException
operation: commit
next: poll|rebalance|consumer
> 2026-12-21 04:10:00.000 ERROR [consumer-1] c.e.bill.InvoiceConsumer : Offset commit failed
| org.apache.kafka.clients.consumer.CommitFailedException: Offset commit cannot be completed since the consumer is not part of an active group for auto partition assignment; it is likely that the consumer was kicked out of the group because partitions were rebalanced after max.poll.interval.ms.
| 	at org.apache.kafka.clients.consumer.internals.ConsumerCoordinator.sendOffsetCommitRequest(ConsumerCoordinator.java:1351)

=== d-d-kafka-large
family: messaging.message-too-large
runtime: java
title: Record exceeds the broker limit
kube: unready
reason: 2097213 bytes|message;larger|max.request.size
unfamiliar: yes
exception: RecordTooLargeException
operation: send
next: size|limit
> 2026-12-21 04:11:00.000 ERROR [main] c.e.doc.DocPublisher : Failed to send DocumentRendered
| java.util.concurrent.ExecutionException: org.apache.kafka.common.errors.RecordTooLargeException: The message is 2097213 bytes when serialized which is larger than 1048576, which is the value of the max.request.size configuration.
| 	at com.example.doc.DocPublisher.publish(DocPublisher.java:47)
| Caused by: org.apache.kafka.common.errors.RecordTooLargeException: The message is 2097213 bytes when serialized which is larger than 1048576, which is the value of the max.request.size configuration.

=== d-d-nats-stream
family: messaging.stream-missing
runtime: go
title: JetStream stream not found
reason: stream not found
operation: subscribe
code: 10059
next: stream
> level=ERROR msg="unable to subscribe telemetry" subject=telemetry.v3 error="nats: API error: code=404 err_code=10059 description=stream not found"

=== d-d-amqp-vhost
family: messaging.vhost-access
runtime: java
title: Broker refuses the virtual host
reason: access to vhost;refused
exception: IOException|ShutdownSignalException
code: 530
next: vhost|permission|broker
> 2026-12-21 04:20:00.000 ERROR [main] c.e.mq.Bootstrap : Broker bootstrap failed
| java.io.IOException: null
| 	at com.rabbitmq.client.impl.AMQChannel.wrap(AMQChannel.java:129)
| Caused by: com.rabbitmq.client.ShutdownSignalException: connection error; protocol method: #method<connection.close>(reply-code=530, reply-text=NOT_ALLOWED - access to vhost 'billing' refused for user 'billing-app', class-id=10, method-id=40)
| 	at com.rabbitmq.utility.ValueOrException.getValue(ValueOrException.java:66)

=== d-d-mongo-dup
family: database.duplicate-key
runtime: node
title: Duplicate key while seeding
reason: duplicate key;sku_1
exception: MongoServerError
code: 11000|E11000
next: sku_1|duplicate|already
> MongoServerError: E11000 duplicate key error collection: shop.products index: sku_1 dup key: { sku: "A-100" }
|     at InsertOneOperation.execute (/app/node_modules/mongodb/lib/operations/insert.js:51:19)
|     at async seed (/app/src/seed.js:22:3) {
|   index: 0,
|   code: 11000,
|   keyValue: { sku: 'A-100' }
| }

=== d-d-cassandra-quorum
family: database.quorum
runtime: java
title: Not enough replicas alive
kube: unready
reason: not enough replicas;quorum|2 required
unfamiliar: yes
exception: UnavailableException
next: replica|availab
> 2026-12-21 04:25:00.000 ERROR [main] c.e.ts.SeriesStore : Failed to query SeriesIndex
| com.datastax.oss.driver.api.core.servererrors.UnavailableException: Not enough replicas available for query at consistency QUORUM (2 required but only 1 alive)
| 	at com.example.ts.SeriesStore.read(SeriesStore.java:55)

=== d-d-liquibase-lock
family: database.changelog-lock
runtime: java
title: Migration lock left behind
reason: change log lock;held by
unfamiliar: yes
exception: LockException
operation: acquire
next: lock
> 2026-12-21 04:30:00.000 ERROR 1 --- [           main] o.s.boot.SpringApplication               : Application run failed
| org.springframework.beans.factory.BeanCreationException: Error creating bean with name 'liquibase': Could not acquire change log lock.  Currently locked by orders-7d9f (10.1.2.3) since 12/20/26, 9:14 PM
| 	at org.springframework.beans.factory.support.AbstractAutowireCapableBeanFactory.initializeBean(AbstractAutowireCapableBeanFactory.java:1804)
| Caused by: liquibase.exception.LockException: Could not acquire change log lock.  Currently held by orders-7d9f (10.1.2.3) since 12/20/26, 9:14 PM
| 	at liquibase.lockservice.StandardLockService.waitForLock(StandardLockService.java:245)

=== d-d-sqlserver-login
family: database.password-rejected
variant-of: e11-db-auth
runtime: dotnet
title: SQL Server login failed
reason: login failed;orders_app
exception: SqlException
code: 18456
next: credential|password|login
> Unhandled exception. Microsoft.Data.SqlClient.SqlException (0x80131904): Login failed for user 'orders_app'.
|    at Microsoft.Data.SqlClient.SqlInternalConnection.OnError(SqlException exception) in /_/src/SqlInternalConnection.cs:line 412
|    at Contoso.Orders.Db.Open() in /src/Db.cs:line 25
| ClientConnectionId:5a1d9d1e-0000-4000-8000-0123456789ab
| Error Number:18456,State:1,Class:14
