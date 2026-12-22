category: authentication

=== d-a-keycloak-disabled
family: identity.client-disabled
runtime: java
title: OAuth client is disabled at the identity provider
reason: client;disabled
unfamiliar: yes
exception: OAuth2AuthorizationException
operation: token|authoriz
next: client|identity provider
> 2026-12-21 07:00:12.411 ERROR 1 --- [           main] c.e.portal.PortalApplication             : Unable to prefetch service token
| org.springframework.security.oauth2.core.OAuth2AuthorizationException: [invalid_client] Client disabled by realm administrator
| 	at org.springframework.security.oauth2.client.endpoint.DefaultClientCredentialsTokenResponseClient.getTokenResponse(DefaultClientCredentialsTokenResponseClient.java:91)
| 	at com.example.portal.ServiceTokens.prefetch(ServiceTokens.java:40)

=== d-a-saml-audience
family: identity.audience-mismatch
runtime: dotnet
title: Token audience does not match
kube: unready
reason: audience;api://ledger-v1|validation failed
exception: SecurityTokenInvalidAudienceException
code: IDX10214
next: audience
> fail: Fabrikam.Ledger.AuthHandler[3]
|       Bearer token was not validated
|       Microsoft.IdentityModel.Tokens.SecurityTokenInvalidAudienceException: IDX10214: Audience validation failed. Audiences: 'api://ledger-v1'. Did not match: validationParameters.ValidAudience: 'api://ledger-v2'.
|          at Microsoft.IdentityModel.Tokens.Validators.ValidateAudience(IEnumerable`1 audiences, SecurityToken securityToken, TokenValidationParameters validationParameters)
|          at Fabrikam.Ledger.AuthHandler.HandleAsync() in /src/AuthHandler.cs:line 52

=== d-a-gcp-key-deleted
family: identity.service-account-key-removed
runtime: python
title: Service account key no longer exists
reason: account not found|invalid_grant;account
exception: RefreshError
next: service account|credential|key
> Traceback (most recent call last):
|   File "/app/publish.py", line 31, in main
|     publisher.publish(topic, payload)
|   File "/usr/lib/python3.12/site-packages/google/oauth2/_client.py", line 71, in _handle_error_response
| google.auth.exceptions.RefreshError: ('invalid_grant: Invalid grant: account not found', {'error': 'invalid_grant', 'error_description': 'Invalid grant: account not found'})

=== d-a-aws-role-trust
family: identity.trust-policy
runtime: go
title: Web identity may not assume the role
reason: not authorized to perform|assumerolewithwebidentity
code: AccessDenied
operation: AssumeRoleWithWebIdentity
next: role|permission|trust
> 2026/12/21 07:10:00 ERROR init exporter: operation error STS: AssumeRoleWithWebIdentity, https response error StatusCode: 403, RequestID: 5f0c1b2a, api error AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity
| exit status 1

=== d-a-ldap-locked
family: identity.directory-lockout
runtime: java
title: Directory bind account locked out
reason: account locked
unfamiliar: yes
exception: AuthenticationException
code: 775
next: account
> 2026-12-21 07:11:12.000 ERROR [main] c.e.dir.DirectorySync : Directory sync cannot continue
| javax.naming.AuthenticationException: [LDAP: error code 49 - 80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, account locked out]
| 	at java.naming/com.sun.jndi.ldap.LdapCtx.mapErrorCode(LdapCtx.java:3261)
| 	at com.example.dir.DirectorySync.run(DirectorySync.java:58)

=== d-a-vault-permission
family: secrets.path-denied
runtime: go
title: Secret store denies the path
reason: permission denied
operation: read
dependency: vault.example.internal
next: permission|policy
> {"level":"fatal","ts":"2026-12-21T07:20:00Z","caller":"boot/secrets.go:44","msg":"cannot read runtime secrets","error":"Error making API request.\n\nURL: GET https://vault.example.internal:8200/v1/kv/data/orders\nCode: 403. Errors:\n\n* 1 error occurred:\n\t* permission denied\n\n"}

=== d-a-hmac-signature
family: identity.signature-mismatch
runtime: node
title: Request signature rejected by partner
kube: unready
reason: signature;does not match
unfamiliar: yes
exception: PartnerApiError
code: SIG_MISMATCH
next: signature|key
> PartnerApiError: The request signature we calculated does not match the signature you provided
|     at PartnerClient.submit (/app/src/partner/client.js:88:13)
|     at process.processTicksAndRejections (node:internal/process/task_queues:95:5) {
|   code: 'SIG_MISMATCH',
|   status: 403
| }

=== d-a-mtls-client-cert
family: network.client-certificate-required
runtime: go
title: Peer requires a client certificate
reason: certificate required
operation: dial|connect|handshake
dependency: ledger-grpc.example.internal
next: certificate
> panic: connect ledger: rpc error: code = Unavailable desc = connection error: desc = "transport: authentication handshake failed: remote error: tls: certificate required", target ledger-grpc.example.internal:8443
|
| goroutine 1 [running]:
| main.mustDial(...)
| 	/src/cmd/api/main.go:73 +0x8c

=== d-a-token-scope
family: identity.scope-missing
runtime: java
title: Token lacks a required scope
kube: unready
reason: scope;shipments.write
unfamiliar: yes
exception: InsufficientScopeException
next: scope
> 2026-12-21 07:31:00.000 ERROR [http-nio-8080-exec-3] c.e.ship.ShipmentClient : Carrier rejected booking
| com.example.ship.InsufficientScopeException: The access token is valid but does not carry the scope shipments.write
| 	at com.example.ship.CarrierClient.book(CarrierClient.java:119)

=== d-a-jwks-unknown-kid
family: identity.signing-key-unknown
runtime: python
title: Token signed with a key the issuer no longer publishes
kube: unready
reason: signing key;kid|matches
unfamiliar: yes
exception: PyJWKClientError
next: signing key|issuer|key
> 2026-12-21 07:40:00,120 ERROR auth.middleware Token rejected
| Traceback (most recent call last):
|   File "/app/auth/middleware.py", line 47, in verify
|     key = jwks.get_signing_key_from_jwt(token)
| jwt.exceptions.PyJWKClientError: Unable to find a signing key that matches: "ops-2025-07"

=== d-a-kerberos-skew
family: identity.kerberos-preauth
runtime: java
title: Kerberos pre-authentication fails
reason: pre-authentication;invalid
exception: KrbException
next: keytab|principal|credential
> 2026-12-21 07:45:00.000 ERROR [main] c.e.hdfs.HdfsMount : Login from keytab failed
| javax.security.auth.login.LoginException: Pre-authentication information was invalid (24)
| 	at com.sun.security.auth.module.Krb5LoginModule.attemptAuthentication(Krb5LoginModule.java:810)
| Caused by: sun.security.krb5.KrbException: Pre-authentication information was invalid (24)
| 	at sun.security.krb5.KrbAsRep.<init>(KrbAsRep.java:76)

=== d-a-azure-json
family: identity.client-credential-expired
variant-of: m01-azure-expired-secret
runtime: java
title: Azure client secret expired, one JSON record
reason: client secret;expired
code: AADSTS7000222
operation: token
next: credential|secret;expir|renew|rotat
not-url: aka.ms
> {"@timestamp":"2026-12-21T07:00:00.000Z","log.level":"ERROR","message":"Failed to acquire token","error.type":"com.microsoft.aad.msal4j.MsalServiceException","error.message":"AADSTS7000222: The provided client secret keys for app '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0' are expired. Visit the Azure portal to create new keys for your app: https://aka.ms/NewClientSecret."}

=== d-a-azure-logfmt
family: identity.client-credential-expired
variant-of: m01-azure-expired-secret
runtime: go
title: Azure client secret expired, logfmt
reason: client secret;expired
code: AADSTS7000222
next: credential|secret;expir|renew|rotat
not-url: aka.ms
> time=2026-12-21T07:00:00Z level=error msg="failed to acquire token" err="AADSTS7000222: The provided client secret keys for app '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0' are expired. Visit https://aka.ms/NewClientSecret"

=== d-a-certificate-assertion
family: identity.assertion-certificate
runtime: dotnet
title: Client assertion certificate is not registered
reason: certificate;not registered
unfamiliar: yes
exception: AuthenticationFailedException
code: AADSTS700027
operation: token|authenticat
next: certificate
> Unhandled exception. Azure.Identity.AuthenticationFailedException: ClientCertificateCredential authentication failed: AADSTS700027: The certificate with identifier used to sign the client assertion is not registered on application.
|    at Azure.Identity.CredentialDiagnosticScope.FailWrapAndThrow(Exception ex, String additionalMessage) in /_/src/CredentialDiagnosticScope.cs:line 138
|    at Contoso.Media.Program.Main(String[] args) in /src/Program.cs:line 21

=== d-a-simulated-rotation
family: identity.simulated-rotation
runtime: java
title: Fault drill simulates an expired certificate
kube: unready
simulated: yes
next: drill|simulat
> 2026-12-21 07:50:00.000 ERROR [drill-1] c.e.drill.FaultDrill : Fault drill: simulated certificate expired response from partner gateway
| com.example.drill.PartnerCertificateExpiredException: client certificate has expired (simulated)
| 	at com.example.drill.FaultDrill.inject(FaultDrill.java:18)

=== d-a-simulated-json
family: identity.simulated-expiry
variant-of: e33-simulated-expiry
runtime: go
title: Simulated secret expiry in a JSON record
kube: unready
simulated: yes
next: drill|simulat
> {"level":"error","msg":"token exchange failed","error":"chaos: simulated client secret expired response from idp"}
