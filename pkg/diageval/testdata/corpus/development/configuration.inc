category: configuration

=== d-c-yaml-parse
family: config.yaml-syntax
runtime: go
title: Configuration file does not parse
reason: yaml;line 14
operation: load|parse|read
next: line 14|yaml|config
> 2026/12/21 03:00:00 FATAL load config: yaml: line 14: did not find expected key

=== d-c-unknown-field
family: config.unknown-field
runtime: go
title: Configuration has a field the version does not know
reason: retention_policy;not found|unknown field
operation: unmarshal|load|pars
next: retention_policy
> ts=2026-12-21T03:01:00Z caller=main.go:120 level=error msg="error loading config from \"/etc/scraper/config.yaml\"" err="yaml: unmarshal errors:\n  line 8: field retention_policy not found in type config.plain"

=== d-c-pydantic
family: config.settings-validation
runtime: python
title: Settings validation lists missing fields
reason: validation error;stripe_webhook_url|field required
exception: ValidationError
next: stripe_webhook_url|setting
> Traceback (most recent call last):
|   File "/app/main.py", line 6, in <module>
|     settings = Settings()
| pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings
| stripe_webhook_url
|   Field required [type=missing, input_value={}, input_type=dict]
|     For further information visit https://errors.pydantic.dev/2.7/v/missing
not-url: errors.pydantic.dev

=== d-c-file-missing
family: config.file-missing
runtime: python
title: Mounted file is absent
reason: no such file;/etc/app/routes.toml
exception: FileNotFoundError
next: routes.toml
> Traceback (most recent call last):
|   File "/app/router.py", line 17, in load_routes
|     with open(path, "rb") as fh:
| FileNotFoundError: [Errno 2] No such file or directory: '/etc/app/routes.toml'

=== d-c-permission-file
family: config.file-permission
runtime: node
title: Data directory is not writable
reason: permission denied;/data/cache
code: EACCES
operation: mkdir|open
next: /data/cache|permission
> Error: EACCES: permission denied, mkdir '/data/cache'
|     at Object.mkdirSync (node:fs:1372:3)
|     at boot (/app/src/boot.js:12:6) {
|   errno: -13,
|   code: 'EACCES',
|   syscall: 'mkdir',
|   path: '/data/cache'
| }

=== d-c-bad-url
family: config.malformed-url
runtime: java
title: Endpoint setting is not a URL
reason: illegal character|expected scheme;index|character
exception: URISyntaxException
next: url|setting|value
> 2026-12-21 03:10:00.000 ERROR [main] c.e.hook.HookClient : Invalid endpoint
| java.lang.IllegalArgumentException: Illegal character in authority at index 8: https://hooks_internal example/ingest
| 	at java.base/java.net.URI.create(URI.java:906)
| 	at com.example.hook.HookClient.<init>(HookClient.java:22)
| Caused by: java.net.URISyntaxException: Illegal character in authority at index 8: https://hooks_internal example/ingest
| 	at java.base/java.net.URI$Parser.fail(URI.java:2995)

=== d-c-flag-unknown
family: config.unknown-flag
runtime: go
title: Unknown command-line flag
reason: enable-turbo;not defined|unknown flag
operation: pars
next: enable-turbo|flag
> flag provided but not defined: -enable-turbo
| Usage of /bin/gateway:
|   -config string
|     	path to the configuration file

=== d-c-feature-conflict
family: config.mutually-exclusive
runtime: java
title: Two settings exclude each other
reason: mutually exclusive;replication
unfamiliar: yes
exception: ConfigConflictException
next: replication|async
> 2026-12-21 03:12:00.000 ERROR [main] c.e.store.StoreBoot : Store refused configuration
| com.example.store.ConfigConflictException: replication.mode=sync and store.async-commit=true are mutually exclusive
| 	at com.example.store.ConfigCheck.verify(ConfigCheck.java:54)

=== d-c-timezone
family: config.unknown-zone
runtime: java
title: Unknown time zone id
reason: unknown time-zone;Europe/Kyivv|region
exception: ZoneRulesException
next: time-zone|zone|Kyivv
> 2026-12-21 03:13:00.000 ERROR [main] c.e.cal.Calendar : Calendar bootstrap failed
| java.time.zone.ZoneRulesException: Unknown time-zone ID: Europe/Kyivv
| 	at java.base/java.time.zone.ZoneRulesProvider.getProvider(ZoneRulesProvider.java:281)

=== d-c-dotnet-options
family: config.options-validation
runtime: dotnet
title: Options validation failure
reason: BatchSize;between 1 and 500
unfamiliar: yes
exception: OptionsValidationException
next: BatchSize
> Unhandled exception. Microsoft.Extensions.Options.OptionsValidationException: DataAnnotation validation failed for 'ExportOptions' members: 'BatchSize' with the error: 'The field BatchSize must be between 1 and 500.'.
|    at Microsoft.Extensions.Options.OptionsFactory`1.Create(String name)
|    at Contoso.Export.Program.Main(String[] args) in /src/Program.cs:line 18

=== d-c-keystore-password
family: config.keystore-unreadable
runtime: java
title: Keystore password does not open the store
reason: keystore;password was incorrect|tampered
exception: IOException|UnrecoverableKeyException
operation: load
next: keystore|password
> 2026-12-21 03:20:00.000 ERROR [main] c.e.tls.TlsBoot : Failed to load ServerKeystore
| java.io.IOException: keystore password was incorrect
| 	at java.base/sun.security.pkcs12.PKCS12KeyStore.engineLoad(PKCS12KeyStore.java:2159)
| Caused by: java.security.UnrecoverableKeyException: failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded
| 	... 12 more

=== d-c-nginx-directive
family: config.nginx-directive
runtime: nginx
title: Unknown nginx directive
reason: unknown directive;proxy_pas
next: proxy_pas|directive
> 2026/12/21 03:21:00 [emerg] 1#1: unknown directive "proxy_pas" in /etc/nginx/conf.d/default.conf:12
| nginx: [emerg] unknown directive "proxy_pas" in /etc/nginx/conf.d/default.conf:12

=== d-c-nginx-upstream
family: config.nginx-upstream-host
runtime: nginx
title: Upstream host does not resolve at start
reason: host not found in upstream;payments-api
next: payments-api
> 2026/12/21 03:22:00 [emerg] 1#1: host not found in upstream "payments-api" in /etc/nginx/conf.d/default.conf:7

=== d-c-env-logfmt
family: config.env-missing
variant-of: e18-missing-env
runtime: go
title: Missing environment variable, logfmt
reason: PAYMENT_API_URL;required|not set
next: PAYMENT_API_URL
> level=fatal msg="cannot start" error="required environment variable PAYMENT_API_URL is not set"

=== d-c-lang-pack
family: config.locale-german
runtime: java
title: German-language configuration error
reason: Konfigurationsdatei;ungültig
unfamiliar: yes
exception: KonfigurationsFehlerException
next: Konfigurationsdatei|konfiguration
> 2026-12-21 03:30:00.000 ERROR [main] d.b.app.Start : Anwendung kann nicht gestartet werden
| de.beispiel.app.KonfigurationsFehlerException: Die Konfigurationsdatei ist ungültig: Schlüssel „währung“ fehlt im Abschnitt „zahlung“
| 	at de.beispiel.app.Start.main(Start.java:27)

=== d-c-schema-version
family: config.schema-version
runtime: python
title: Config schema is older than the binary supports
reason: schema version 3;no longer supported|minimum
unfamiliar: yes
exception: ConfigSchemaError
next: schema|version
> Traceback (most recent call last):
|   File "/opt/agent/boot.py", line 40, in <module>
|     cfg = load("/etc/agent/agent.yaml")
| agent.config.ConfigSchemaError: schema version 3 is no longer supported; minimum is 5 (run agent-migrate on the file)
