category: runtime

=== r-t-lease-held
family: runtime.lease-held
operation: start
runtime: go
title: Another instance holds the lease
reason: lease;held by
subject: lease
settles: holds|holder|held|releas|running|owner
recovers: lease|schedul
avoid: network
> {"level":"fatal","ts":1766282400.1,"caller":"sched/lead.go:55","msg":"failed to start scheduler","error":"lease nightly-close is held by worker-b"}

=== r-t-lock-timeout
family: runtime.lock-timeout
operation: migrat|run
runtime: java
title: A lock wait times out; the network is not involved
reason: lock
subject: lock
settles: holds|holder|held|blocking|transaction|session
recovers: migrat|lock
avoid: reachable;firewall;network
> 2026-12-21 02:00:00.000 ERROR [main] c.b.db.Migrator : Failed to run migration
| com.birch.db.MigrationException: timed out waiting for lock on table account_balance
| 	at com.birch.db.Migrator.migrate(Migrator.java:101)

=== r-t-disk-full
family: runtime.disk-full
runtime: python
title: A volume is full
reason: No space left;/var/spool/ingest
subject: /var/spool/ingest|volume|disk
settles: usage|free|space|full|capacity
recovers: spool|write
avoid: delete
> Traceback (most recent call last):
|   File "/srv/ingest/spool.py", line 90, in write_spool
|     f.write(chunk)
| OSError: [Errno 28] No space left on device: '/var/spool/ingest/part-7'

=== r-t-pool
family: runtime.pool-exhausted
operation: load
runtime: java
title: A connection pool runs dry
reason: pool;exhausted
subject: pool
settles: in use|usage|use of|size|limit|leak|held
recovers: order|connection|pool
> 2026-12-21 02:00:00.000 ERROR [main] c.o.db.Orders : Failed to load orders
| com.opal.db.PoolException: connection pool orders-main exhausted: 20 of 20 in use
| 	at com.opal.db.Pool.borrow(Pool.java:64)

=== r-t-port-taken
family: runtime.port-in-use
runtime: node
title: The port is already taken
reason: EADDRINUSE;8443
subject: 8443|port|address
settles: which|what|other|already|process|sidecar
recovers: listen|8443|address|start
> Error: listen EADDRINUSE: address already in use 0.0.0.0:8443
|     at Server.setupListenHandle [as _listen2] (node:net:1817:16)
|     at startServer (/app/src/server.js:19:10)

=== r-t-null
family: runtime.null-price
runtime: python
title: A missing value is used
reason: NoneType
subject: price.py|value
settles: populated|set|comes from|source|assigned|where
recovers: price|TypeError
avoid: the setting
> Traceback (most recent call last):
|   File "/srv/shop/price.py", line 12, in format_price
|     return "EUR " + amount
| TypeError: can only concatenate str (not "NoneType") to str

=== r-t-native-lib
family: runtime.library-missing
runtime: python
title: A shared library is absent from the image
reason: libgeos_c.so.1
subject: libgeos_c.so.1
settles: image|installed|present|exist
recovers: libgeos|import|load
> Traceback (most recent call last):
|   File "/srv/geo/main.py", line 3, in <module>
|     import shapely
| ImportError: libgeos_c.so.1: cannot open shared object file: No such file or directory
