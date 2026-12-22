# Failures only their application can name. No vocabulary of the engine
# recognizes them, so the reported reason is the useful evidence.
category: business
unfamiliar: yes

=== d-u-inventory-rejected
family: business.warehouse-suspended
runtime: java
title: Reservation rejected; the type has no Exception suffix
reason: warehouse;suspended;reconciliation
exception: InventoryReservationRejected
operation: reserv
next: warehouse|reconciliation
> 2026-12-21 02:00:00.000 ERROR [main] c.e.stock.ReservationJob : Reservation job stopped
| com.example.stock.InventoryReservationRejected: warehouse is suspended for scheduled reconciliation
| 	at com.example.stock.Reservations.reserve(Reservations.java:71)
| 	at com.example.stock.ReservationJob.run(ReservationJob.java:28)

=== d-u-checkpoint
family: business.checkpoint-ahead
runtime: python
title: Custom type with a Failure suffix
reason: checkpoint;ahead of
exception: CustomPipelineCheckpointFailure
next: checkpoint
> Traceback (most recent call last):
|   File "/app/pipeline/run.py", line 140, in resume
|     raise CustomPipelineCheckpointFailure(msg)
| pipeline.errors.CustomPipelineCheckpointFailure: checkpoint 8841 is ahead of the committed watermark 8790

=== d-u-tariff-quota
family: business.quota-exhausted
runtime: dotnet
title: Export quota used up
reason: export quota;December|consumed
exception: ExportQuotaConsumedException
next: quota
> Unhandled exception. Fabrikam.Customs.ExportQuotaConsumedException: The December export quota for commodity 7208 is fully consumed.
|    at Fabrikam.Customs.QuotaGate.Admit(Declaration d) in /src/QuotaGate.cs:line 64
|    at Fabrikam.Customs.Program.Main() in /src/Program.cs:line 11

=== d-u-trading-halt
family: business.trading-halt
runtime: go
title: Exchange halted the instrument
reason: trading halt;instrument
next: halt|instrument
> {"level":"error","ts":1766282400.1,"caller":"router/orders.go:88","msg":"order router stopped","error":"instrument XK-90 is under a trading halt issued by the venue"}

=== d-u-clinical-consent
family: business.consent-missing
runtime: node
title: Consent form version missing
kube: unready
reason: consent form;version 4
exception: ConsentVersionError
next: consent
> ConsentVersionError: study ORCHID requires consent form version 4 and only version 3 is published
|     at loadStudy (/app/src/studies.js:57:11)
|     at async boot (/app/src/index.js:18:3)

=== d-u-feature-expired
family: business.trial-ended
runtime: python
title: Trial tenant ended
reason: trial;ended
operation: provision
next: trial
> 2026-12-21 02:10:00,000 ERROR provisioner cannot provision workspace: trial period ended on 2026-12-01 and no plan was chosen

=== d-u-logfmt-reason
family: business.route-blackout
runtime: go
title: Logfmt with a reason field
reason: blackout;corridor|route
next: blackout|corridor
> level=error ts=2026-12-21T02:11:00Z caller=dispatch.go:51 msg="dispatch refused" reason="corridor NORTH-3 is in blackout until dawn"

=== d-u-json-cause
family: business.batch-imbalance
runtime: java
title: Structured record with a cause field
reason: debits;credits
next: debits|credits|batch
> {"severity":"ERROR","message":"Posting batch refused","cause":"batch 5512 is out of balance: debits exceed credits by 14.20","service":"ledger-poster"}

=== d-u-plain-abort
family: business.fleet-grounded
runtime: cobol
title: Plain text without any logger
reason: fleet;grounded|maintenance hold
next: fleet|maintenance
> ABORT: fleet group C is grounded by maintenance hold MH-12

=== d-u-spanish
family: business.closed-period-spanish
runtime: java
title: Spanish-language business failure
reason: ejercicio fiscal;cerrado
exception: EjercicioCerradoException
next: ejercicio
> 2026-12-21 02:20:00.000 ERROR [main] e.e.conta.Asientos : No se pudo registrar el asiento
| es.ejemplo.conta.EjercicioCerradoException: El ejercicio fiscal 2025 está cerrado y no admite asientos nuevos
| 	at es.ejemplo.conta.Asientos.registrar(Asientos.java:39)

=== d-u-japanese
family: business.stocktake-japanese
runtime: python
title: Japanese-language business failure
reason: 棚卸
exception: StocktakeInProgress
next: 棚卸
> Traceback (most recent call last):
|   File "/app/zaiko.py", line 33, in reserve
|     raise StocktakeInProgress(msg)
| zaiko.StocktakeInProgress: 倉庫7は棚卸中のため出庫できません

=== d-u-inventory-json
family: business.warehouse-suspended
variant-of: d-u-inventory-rejected
runtime: java
title: Reservation rejected, JSON record
reason: warehouse;suspended;reconciliation
next: warehouse|reconciliation
> {"level":"ERROR","logger":"c.e.stock.ReservationJob","message":"Reservation job stopped","exception":{"class":"com.example.stock.InventoryReservationRejected","message":"warehouse is suspended for scheduled reconciliation"}}

=== d-u-inventory-python
family: business.warehouse-suspended
variant-of: d-u-inventory-rejected
runtime: python
title: Reservation rejected, Python traceback
reason: warehouse;suspended;reconciliation
exception: InventoryReservationRejected
next: warehouse|reconciliation
> Traceback (most recent call last):
|   File "/app/stock.py", line 21, in reserve
|     raise InventoryReservationRejected(reason)
| stock.InventoryReservationRejected: warehouse is suspended for scheduled reconciliation

=== d-u-inventory-dotnet
family: business.warehouse-suspended
variant-of: d-u-inventory-rejected
runtime: dotnet
title: Reservation rejected, .NET console logger
reason: warehouse;suspended;reconciliation
exception: InventoryReservationRejected
next: warehouse|reconciliation
> crit: Contoso.Stock.ReservationJob[12]
|       Reservation job stopped
|       Contoso.Stock.InventoryReservationRejected: warehouse is suspended for scheduled reconciliation
|          at Contoso.Stock.Reservations.Reserve(Int32 id) in /src/Reservations.cs:line 71
