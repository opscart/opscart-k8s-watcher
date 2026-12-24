# DI-05B recommendation incidents. "subject" is what the next check must be
# about, "settles" the open question it must answer, "recovers" what recovery
# must be observed on, "avoid" what the evidence does not support.
category: business
unfamiliar: yes

=== r-b-vessel-berth
family: business.berth-suspended
operation: assign
runtime: java
title: A berth is suspended; nothing else explains the stop
reason: berth;suspended;dredging
subject: berth
settles: still|current|state|status|lifted|resume|until|suspended
recovers: assign|berth
avoid: misconfigur;code bug
> 2026-12-21 02:00:00.000 ERROR [main] c.h.port.PlanRunner : Failed to assign vessel
| com.harbor.port.BerthAssignmentDeclined: berth N7 is suspended while dredging is in progress
| 	at com.harbor.port.Assigner.assign(Assigner.java:58)
| 	at com.harbor.port.PlanRunner.run(PlanRunner.java:31)

=== r-b-ledger-period
family: business.period-locked
operation: post
runtime: dotnet
title: A posting period is locked
reason: posting period;locked
subject: period
settles: still|current|state|status|unlock|reopen|locked
recovers: post
avoid: database lock;deadlock
> Unhandled exception. Tailspin.Ledger.PeriodGuardViolation: Cannot post journal because the posting period 2026-11 is locked.
|    at Tailspin.Ledger.JournalWriter.Post(Journal j) in /src/JournalWriter.cs:line 92
|    at Tailspin.Ledger.Program.Main() in /src/Program.cs:line 14

=== r-b-recipe-approval
family: business.approval-missing
runtime: python
title: A batch needs an approval nobody has given
reason: recipe;approv
subject: recipe|approval
settles: whether|approved|approval|exists|given
recovers: batch|recipe
> Traceback (most recent call last):
|   File "/srv/mes/batch.py", line 210, in start_batch
|     raise RecipeNotReleased(msg)
| mes.errors.RecipeNotReleased: recipe R-118 has not been approved by quality assurance

=== r-b-tier-version
family: business.version-mismatch
runtime: node
title: A plan demands a newer agreement than the account has
kube: unready
reason: plan;agreement;version
subject: agreement
settles: version|compare|7|5
recovers: agreement|entitlement|loadEntitlements|unhandled|EntitlementGap
> EntitlementGap: plan ATLAS requires agreement version 7 but the account accepted version 5
|     at loadEntitlements (/app/src/entitlements.js:44:9)
|     at async boot (/app/src/main.js:12:3)

=== r-b-cursor-behind
family: business.position-comparison
runtime: go
title: A replay cursor lies behind the retained range
reason: cursor;behind|older
subject: cursor
settles: compare|retained|oldest|position
recovers: replay
> {"level":"error","ts":1766282400.1,"caller":"replay/run.go:61","msg":"replay stopped","error":"cursor 40112 is behind the oldest retained segment 52210"}

=== r-b-carrier-refused
family: business.partner-rejection
operation: submit
runtime: java
title: A partner rejects a manifest with its own reason
reason: carrier;manifest;weight
subject: manifest|weight|carrier
settles: weight|declared|compare|value|limit|reject
recovers: manifest|submit
avoid: network;credential
> 2026-12-21 02:00:00.000 ERROR [main] c.f.ship.Booker : Failed to submit manifest
| com.freight.ship.CarrierDeclined: carrier rejected manifest M-2207: declared weight 0 is not allowed for class HAZ
| 	at com.freight.ship.CarrierClient.submit(CarrierClient.java:133)

=== r-b-roster-overlap
family: business.overlap
runtime: python
title: Two assignments overlap
reason: shift;overlap
subject: shift|roster
settles: overlap|both|compare|which|conflict
recovers: roster|publish
> Traceback (most recent call last):
|   File "/srv/roster/publish.py", line 77, in publish_roster
|     raise RosterConflict(msg)
| roster.errors.RosterConflict: shift S-41 overlaps shift S-40 for crew 9

=== r-b-embargo
family: business.effective-date
runtime: dotnet
title: A document is not effective yet
reason: price list;effective
subject: price list
settles: effective|date|when|until|whether
recovers: price|publish
> Unhandled exception. Proseware.Pricing.CatalogEmbargo: price list Q1 is not effective until 2027-01-01
|    at Proseware.Pricing.Publisher.PublishPrices() in /src/Publisher.cs:line 48
