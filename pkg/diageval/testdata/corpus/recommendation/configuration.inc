category: configuration

=== r-c-setting-absent
family: configuration.setting-missing
runtime: python
title: A named setting is absent
reason: LEDGER_REGION
subject: LEDGER_REGION
settles: set|defined|configur|provided
recovers: LEDGER_REGION|settings|load
avoid: us-east
> Traceback (most recent call last):
|   File "/srv/app/settings.py", line 18, in load_settings
|     raise SettingsError("LEDGER_REGION is not set")
| app.settings.SettingsError: LEDGER_REGION is not set

=== r-c-range
family: configuration.value-out-of-range
operation: start
runtime: java
title: A setting is out of its range and the range is stated
reason: worker.batch-size;between
subject: worker.batch-size
settles: range|between|1|500|value|allowed
recovers: worker.batch-size|start|configur
> 2026-12-21 02:00:00.000 ERROR [main] c.a.work.Boot : Failed to start worker
| java.lang.IllegalArgumentException: worker.batch-size must be between 1 and 500 but was 5000
| 	at com.acme.work.Config.check(Config.java:77)

=== r-c-profile-mismatch
family: configuration.two-settings-disagree
runtime: dotnet
title: Two settings contradict each other
unfamiliar: yes
reason: storage mode;replica
subject: storage mode|replica
settles: compare|conflict|both|require|combination
recovers: start|storage|replica
> Unhandled exception. Contoso.Store.TopologyException: storage mode shared requires replica count 1 but replica count is 3
|    at Contoso.Store.Topology.Validate() in /src/Topology.cs:line 29

=== r-c-schema-behind
family: configuration.schema-version
operation: open
runtime: go
title: The binary expects a newer schema
unfamiliar: yes
reason: schema;version
subject: schema
settles: version|migration|compare|31|29
recovers: schema|start|open
avoid: drop;delete
> {"level":"fatal","ts":1766282400.1,"caller":"store/open.go:73","msg":"failed to open store","error":"schema version 29 is older than required version 31"}

=== r-c-template
family: configuration.file-invalid
runtime: python
title: A configuration file does not parse
reason: routes.yaml;mapping
subject: routes.yaml
settles: line 14|syntax|parse|content|valid
recovers: routes|load|parse
> Traceback (most recent call last):
|   File "/srv/edge/routes.py", line 33, in load_routes
|     return yaml.safe_load(f)
| yaml.scanner.ScannerError: mapping values are not allowed here in "/etc/edge/routes.yaml", line 14, column 9
