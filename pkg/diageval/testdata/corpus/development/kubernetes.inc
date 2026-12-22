# Failures Kubernetes itself explains. Where a log exists it must not displace
# the Kubernetes evidence unless it states an application failure.
category: kubernetes
runtime: none

=== d-k-image-tag
family: kubernetes.image-pull
title: Image tag does not exist
kube: image
kube-fact: image pull
state: nolog

=== d-k-config-key
family: kubernetes.config-reference
title: Referenced ConfigMap key is missing
kube: config
kube-fact: configuration
state: nolog

=== d-k-unschedulable-cpu
family: kubernetes.insufficient-cpu
title: No node has enough CPU
kube: unsched
kube-fact: scheduled
state: nolog

=== d-k-secret-volume
family: kubernetes.volume-source-missing
title: Secret volume source is missing
kube: mount
kube-fact: mount|volume
state: nolog

=== d-k-oom-with-log
family: kubernetes.oomkilled-with-output
title: OOMKilled while the application logs normal work
kube: oom
kube-fact: OOMKilled
next: memory
forbid: application failure
| 2026-12-21T08:10:00Z INFO loading index segment 1 of 40
| 2026-12-21T08:10:04Z INFO loading index segment 2 of 40
| 2026-12-21T08:10:09Z INFO loading index segment 3 of 40

=== d-k-oom-recovered-noise
family: kubernetes.oomkilled-with-recovered-error
title: OOMKilled after a transient error the application recovered from
kube: oom
kube-fact: OOMKilled
next: memory
~ 2026-12-21 08:10:00.000 ERROR [main] c.e.idx.Loader : Failed to fetch segment manifest: connection reset by peer
| 2026-12-21 08:10:02.000  INFO [main] c.e.idx.Loader : Segment manifest fetch succeeded on attempt 2
| 2026-12-21 08:10:09.000  INFO [main] c.e.idx.Loader : loaded 3 of 40 segments

=== d-k-exit137-not-oom
family: kubernetes.sigkill-without-oom
title: Exit 137 without an OOM report
kube: sigkill
kube-fact: killed|137
forbid: OOMKilled by the
| INFO serving on :9000
| INFO handled 4100 requests

=== d-k-exit0-always
family: kubernetes.completes-under-always
title: A one-shot task under restartPolicy Always
kube: exit0
kube-fact: code 0
| report generation started
| report generation finished, 118 rows written

=== d-k-liveness
family: kubernetes.liveness-failing
title: Liveness endpoint does not answer
kube: liveness
kube-fact: liveness
| INFO accepting work
| INFO queue depth 12

=== d-k-start-command
family: kubernetes.start-command
title: Entrypoint does not exist
kube: startcmd
kube-fact: failed to start|start
state: nolog

=== d-k-evicted
family: kubernetes.evicted
title: Pod evicted for ephemeral storage
kube: evicted
kube-fact: evicted
state: nolog

=== d-k-init-migration
family: kubernetes.init-blocks-start
runtime: python
title: Init container cannot reach the schema service
kube: init
target: prepare/previous
reason: schema service|schema-registry-api;maintenance
unfamiliar: yes
exception: SchemaServiceUnavailable
next: schema
> Traceback (most recent call last):
|   File "/init/prepare.py", line 22, in <module>
|     client.sync()
| prepare.SchemaServiceUnavailable: schema service rejected sync: tenant catalog is in maintenance until 09:00 UTC

=== d-k-sidecar-failing
family: kubernetes.sidecar-fails
runtime: go
title: The sidecar crashes, the application is healthy
kube: sidecar
target: log-shipper/previous
reason: parser;json_strict|unknown parser
unfamiliar: yes
next: parser
> 2026/12/21 09:00:01 [error] pipeline aborted: unknown parser "json_strict" referenced by input tail.0
| 2026/12/21 09:00:01 [error] exiting

=== d-k-mesh-app-fails
family: kubernetes.mesh-app-fails
runtime: java
title: The application crashes beside a healthy, first-listed mesh proxy
kube: mesh
target: app/previous
reason: tariff table;effective date
unfamiliar: yes
exception: TariffTableStaleException
next: tariff
> 2026-12-21 09:12:44.010 ERROR 1 --- [           main] c.e.rating.RatingEngine                  : Rating engine refused to start
| com.example.rating.TariffTableStaleException: Tariff table 2026-Q3 has passed its effective date and no successor is loaded
| 	at com.example.rating.TariffLoader.activate(TariffLoader.java:77)
| 	at com.example.rating.RatingEngine.start(RatingEngine.java:31)
