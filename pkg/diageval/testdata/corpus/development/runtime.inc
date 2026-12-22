category: runtime

=== d-r-npe-helpful
family: runtime.null-dereference
runtime: java
title: Helpful NullPointerException message
kube: unready
reason: discount;null
exception: NullPointerException
next: DiscountService.java|null
> 2026-12-21 05:00:00.000 ERROR 1 --- [nio-8080-exec-4] o.a.c.c.C.[.[.[/].[dispatcherServlet]    : Servlet.service() for servlet [dispatcherServlet] threw exception
| java.lang.NullPointerException: Cannot invoke "com.example.cart.Discount.rate()" because "discount" is null
| 	at com.example.cart.DiscountService.apply(DiscountService.java:44)
| 	at com.example.cart.CartController.total(CartController.java:80)

=== d-r-class-not-found
family: runtime.class-missing
runtime: java
title: Class missing from the image
reason: com.example.plugins.TaxPlugin
exception: ClassNotFoundException
next: TaxPlugin|class
> Exception in thread "main" java.lang.ClassNotFoundException: com.example.plugins.TaxPlugin
| 	at java.base/jdk.internal.loader.BuiltinClassLoader.loadClass(BuiltinClassLoader.java:641)
| 	at com.example.plugins.PluginHost.main(PluginHost.java:15)

=== d-r-unsupported-class-version
family: runtime.class-version
runtime: java
title: Compiled for a newer runtime
reason: class file version;more recent|65.0
unfamiliar: yes
exception: UnsupportedClassVersionError
next: java|runtime|version
> Error: LinkageError occurred while loading main class com.example.app.Main
> java.lang.UnsupportedClassVersionError: com/example/app/Main has been compiled by a more recent version of the Java Runtime (class file version 65.0), this version of the Java Runtime only recognizes class file versions up to 61.0

=== d-r-bean-ambiguous
family: runtime.bean-ambiguous
runtime: java
title: Two candidates for one injection point
reason: expected single matching bean;found 2
unfamiliar: yes
exception: NoUniqueBeanDefinitionException
operation: start|create|creat
next: bean
> 2026-12-21 05:05:00.000 ERROR 1 --- [           main] o.s.boot.SpringApplication               : Application run failed
| org.springframework.beans.factory.UnsatisfiedDependencyException: Error creating bean with name 'checkoutController': Unsatisfied dependency expressed through constructor parameter 0
| 	at org.springframework.beans.factory.support.ConstructorResolver.createArgumentArray(ConstructorResolver.java:795)
| Caused by: org.springframework.beans.factory.NoUniqueBeanDefinitionException: No qualifying bean of type 'com.example.pay.Gateway' available: expected single matching bean but found 2: stripeGateway,adyenGateway
| 	at org.springframework.beans.factory.config.DependencyDescriptor.resolveNotUnique(DependencyDescriptor.java:218)

=== d-r-spring-analyzer
family: runtime.startup-analyzer
runtime: java
title: Spring failure analyzer banner
reason: required a bean of type;LedgerPort|not be found
operation: start
next: LedgerPort|bean
| 2026-12-21 05:06:00.000  INFO 1 --- [           main] c.e.ledger.LedgerApplication             : Starting LedgerApplication v1.0 using Java 21 with PID 1
> 2026-12-21 05:06:03.000 ERROR 1 --- [           main] o.s.b.d.LoggingFailureAnalysisReporter   :
|
| ***************************
| APPLICATION FAILED TO START
| ***************************
|
| Description:
|
| Parameter 0 of constructor in com.example.ledger.Posting required a bean of type 'com.example.ledger.LedgerPort' that could not be found.
|
| Action:
|
| Consider defining a bean of type 'com.example.ledger.LedgerPort' in your configuration.

=== d-r-py-attribute
family: runtime.attribute-missing
runtime: python
title: Method called on None
reason: nonetype;get_text
exception: AttributeError
next: scrape.py|none
> Traceback (most recent call last):
|   File "/app/scrape.py", line 88, in parse_row
|     return cell.find("a").get_text()
| AttributeError: 'NoneType' object has no attribute 'get_text'

=== d-r-py-chained
family: runtime.chained-python
runtime: python
title: A parse error wrapped by a domain error
reason: expecting value;line 1 column 1
exception: JSONDecodeError
next: json|quotes.py|value
> Traceback (most recent call last):
|   File "/app/quotes.py", line 14, in load
|     return json.loads(body)
|   File "/usr/lib/python3.12/json/decoder.py", line 355, in raw_decode
|     raise JSONDecodeError("Expecting value", s, err.value) from None
| json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)
|
| The above exception was the direct cause of the following exception:
|
| Traceback (most recent call last):
|   File "/app/main.py", line 30, in <module>
|     quotes = load()
|   File "/app/quotes.py", line 16, in load
|     raise QuoteFeedError("quote feed unusable") from exc
| quotes.QuoteFeedError: quote feed unusable

=== d-r-py-assert
family: runtime.assertion
runtime: python
title: Assertion with a stated reason
reason: embedding dimension;768
unfamiliar: yes
exception: AssertionError
next: dimension|index.py
> Traceback (most recent call last):
|   File "/app/index.py", line 52, in build
|     assert dim == cfg.dim, f"embedding dimension {dim} does not match index dimension {cfg.dim}"
| AssertionError: embedding dimension 1024 does not match index dimension 768

=== d-r-node-undefined
family: runtime.undefined-property
runtime: node
title: Property read on undefined
reason: undefined;locale
exception: TypeError
next: render.js
> /app/src/render.js:31
|   const lang = req.user.locale.split('-')[0];
|                         ^
|
> TypeError: Cannot read properties of undefined (reading 'locale')
|     at render (/app/src/render.js:31:25)
|     at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)

=== d-r-node-heap
family: runtime.heap-limit
runtime: node
title: JavaScript heap exhausted
reason: heap out of memory|heap limit
next: memory|heap
| <--- Last few GCs --->
| [1:0x7f1c]   318233 ms: Mark-Compact 2046.1 (2082.0) -> 2045.9 (2082.0) MB
> FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory
| ----- Native stack trace -----

=== d-r-go-nil-map
family: runtime.nil-map
runtime: go
title: Assignment to a nil map
reason: assignment to entry in nil map
kube: crash
next: registry.go|map
> panic: assignment to entry in nil map
|
| goroutine 17 [running]:
| example.com/app/registry.(*Registry).Add(0x0, {0xc000012345, 0x5})
| 	/src/registry/registry.go:41 +0x55
| created by main.main in goroutine 1
| 	/src/main.go:20 +0x88

=== d-r-go-wrapped-panic
family: runtime.wrapped-go
runtime: go
title: Wrapped errors in a panic
reason: rule set;duplicate priority
unfamiliar: yes
operation: load|compile
next: rule|priority
> panic: load rules: compile rule set "fraud-eu": duplicate priority 40 in rules 7 and 12
|
| goroutine 1 [running]:
| main.main()
| 	/src/cmd/scorer/main.go:58 +0x1f3

=== d-r-go-deadlock
family: runtime.deadlock
runtime: go
title: All goroutines asleep
reason: all goroutines are asleep|deadlock
unfamiliar: yes
next: goroutine|deadlock|main.go
> fatal error: all goroutines are asleep - deadlock!
|
| goroutine 1 [chan receive]:
| main.main()
| 	/src/main.go:14 +0x2c

=== d-r-dotnet-inner
family: runtime.dotnet-inner
runtime: dotnet
title: Aggregate exception with an inner cause
reason: temperature;out of range|between
unfamiliar: yes
exception: SensorConfigurationException
next: temperature|sensor
> Unhandled exception. System.AggregateException: One or more hosted services failed to start. (Sensor 14 temperature floor is out of range: must lie between -40 and 85)
|  ---> Contoso.Sensors.SensorConfigurationException: Sensor 14 temperature floor is out of range: must lie between -40 and 85
|    at Contoso.Sensors.Registry.Validate(Sensor s) in /src/Registry.cs:line 77
|    --- End of inner exception stack trace ---
|    at Contoso.Sensors.Host.StartAsync() in /src/Host.cs:line 20

=== d-r-dotnet-missing-method
family: runtime.missing-method
runtime: dotnet
title: Assembly mismatch
reason: method not found;ReadOnlySpan|Parse
exception: MissingMethodException
next: assembly|version|method
> Unhandled exception. System.MissingMethodException: Method not found: 'Int32 Contoso.Codec.Frame.Parse(System.ReadOnlySpan`1<Byte>)'.
|    at Contoso.Gateway.Reader.Next() in /src/Reader.cs:line 33

=== d-r-rust-panic
family: runtime.rust-panic
runtime: rust
title: A runtime with no dedicated parser
reason: snapshot;checksum
unfamiliar: yes
next: snapshot|checksum
> thread 'main' panicked at src/store.rs:88:14:
| failed to open store: SnapshotCorrupt { reason: "snapshot 41 checksum differs from manifest" }
| note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

=== d-r-ruby-boot
family: runtime.ruby-boot
runtime: ruby
title: Ruby error line with location prefix
reason: rake task;environment|don't know how to build
unfamiliar: yes
next: task
> rake aborted!
| Don't know how to build task 'db:prepare_tenant' (See the list of available tasks with `rake --tasks`)
| /app/bin/rake:4:in `<main>'

=== d-r-shell-exec
family: runtime.shell-command
runtime: shell
title: Entrypoint script calls a missing command
reason: envsubst;not found
next: envsubst
> /docker-entrypoint.sh: line 14: envsubst: command not found

=== d-r-php-fatal
family: runtime.php-fatal
runtime: php
title: PHP fatal error
reason: undefined function|sodium_crypto_box
unfamiliar: yes
next: sodium|function
> PHP Fatal error:  Uncaught Error: Call to undefined function sodium_crypto_box() in /var/www/app/Vault.php:23
| Stack trace:
| #0 /var/www/app/boot.php(9): Vault->seal()
| #1 {main}
|   thrown in /var/www/app/Vault.php on line 23

=== d-r-npe-json
family: runtime.null-dereference
variant-of: d-r-npe-helpful
runtime: java
title: Helpful NullPointerException in Logstash JSON
kube: unready
reason: discount;null
exception: NullPointerException
next: DiscountService.java|null
> {"@timestamp":"2026-12-21T05:00:00.000Z","@version":"1","message":"Servlet.service() threw exception","logger_name":"org.apache.catalina.core","thread_name":"http-nio-8080-exec-4","level":"ERROR","stack_trace":"java.lang.NullPointerException: Cannot invoke \"com.example.cart.Discount.rate()\" because \"discount\" is null\n\tat com.example.cart.DiscountService.apply(DiscountService.java:44)\n\tat com.example.cart.CartController.total(CartController.java:80)\n"}
