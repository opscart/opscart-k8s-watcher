category: access

=== r-a-bucket-denied
family: access.denied-named
operation: put
runtime: python
title: A named identity is denied a named action
reason: not authorized;PutObject
subject: ledger-archive|export-writer|identity|role
settles: permission|policy|allow|grant
recovers: upload|export
avoid: expired;rotate
> Traceback (most recent call last):
|   File "/srv/export/upload.py", line 64, in upload_archive
|     client.put_object(Bucket=bucket, Key=key, Body=body)
| botocore.exceptions.ClientError: An error occurred (AccessDenied) when calling the PutObject operation: role export-writer is not authorized to perform PutObject on ledger-archive

=== r-a-audience
family: access.token-audience
operation: authenticat
runtime: go
title: A token is rejected for its audience, not its age
reason: audience
subject: audience
settles: compare|expect|configured|value
recovers: token|gateway|audience
avoid: expired;rotate;renew
> {"level":"error","ts":1766282400.1,"caller":"gateway/auth.go:102","msg":"failed to authenticate to gateway","error":"token audience \"billing-dev\" does not match expected audience \"billing\""}

=== r-a-cert-expired
family: access.certificate-expired
operation: connect
runtime: go
title: A peer certificate has expired
reason: certificate;expired
subject: certificate
settles: expir|validity|valid|issuer|renew
recovers: ledger.example.test|certificate|connect|sync
avoid: password
> {"level":"fatal","ts":1766282400.1,"caller":"sync/main.go:40","msg":"failed to connect to ledger","error":"Get \"https://ledger.example.test/v1/feed\": tls: failed to verify certificate: x509: certificate has expired or is not yet valid"}

=== r-a-db-password
family: access.login-rejected
runtime: node
title: A database rejects a login
reason: password authentication failed;report_reader
subject: report_reader|report reader|credential|login
settles: credential|password|accept|valid|current
recovers: connect|database|login|auth
avoid: expired
> error: password authentication failed for user "report_reader"
|     at Parser.parseErrorMessage (/app/node_modules/pg-protocol/dist/parser.js:283:98)
|     at async connectDatabase (/app/src/db.js:21:5)

=== r-a-account-disabled
family: access.account-disabled
operation: open
runtime: java
title: The service account is disabled, so its password is not the question
unfamiliar: yes
reason: account;disabled
subject: account
settles: disabled|enabled|state|status
recovers: ingest|account|sign
avoid: rotate;expired
> 2026-12-21 02:00:00.000 ERROR [main] c.n.feed.Ingest : Failed to open ingest session
| com.northwind.feed.SessionRefused: account svc-ingest is disabled
| 	at com.northwind.feed.Session.open(Session.java:39)
