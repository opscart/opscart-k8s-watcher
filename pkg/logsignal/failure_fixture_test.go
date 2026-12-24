package logsignal

import (
	"fmt"
	"strings"
)

// Synthetic, anonymized Spring Boot startup logs. Every name, host and
// entity is invented; production code matches none of them.

// springRoot is the deepest exception of the startup chain.
type springRoot struct {
	typ, msg string
}

var serviceBusRoot = springRoot{"com.microsoft.azure.servicebus.primitives.MessagingEntityNotFoundException",
	"The messaging entity 'sb://example.servicebus.windows.net/orders/subscriptions/order-consumer' could not be found."}

// springLayout varies how the log prints the same failure.
type springLayout struct {
	oneLine bool   // the exception type and message share a line, as in production
	indent  string // frame indentation
	pad     string // spacing inside the Spring prefix
	second  int    // first record's second
}

// springPrefix is a Spring Boot console prefix.
func springPrefix(l springLayout, n int, level, logger string) string {
	return fmt.Sprintf("2026-12-20 11:58:%02d.%03d%s%5s 1 --- [           main] %-40s : ",
		(l.second+n/20)%60, (n*37)%1000, l.pad, level, logger)
}

// springStartup is a 200-line log of an application whose context
// initialization fails on root, then shuts down, logs cleanup failures and
// reports the run failure again.
func springStartup(root springRoot, l springLayout) []string {
	var out []string
	n := 0
	rec := func(level, logger, msg string) {
		out = append(out, springPrefix(l, n, level, logger)+msg)
		n++
	}
	raw := func(text string) { out = append(out, text) }
	frames := func(k int, pkg string) {
		for i := 0; i < k; i++ {
			raw(fmt.Sprintf("%sat %s.Stage%d.run(Stage%d.java:%d) ~[app.jar:1.4.2]", l.indent, pkg, i, i, 40+i))
		}
	}
	chain := func(sep string) []string {
		ace := "org.springframework.context.ApplicationContextException:"
		bie := "org.springframework.beans.factory.BeanInitializationException:"
		if sep == "" {
			return []string{ace + " Failed to start bean 'relayFlow'; nested exception is " + bie +
				" Failed to initialize Azure ServiceBus EntityClient; nested exception is " + root.typ + ": " + root.msg}
		}
		return []string{ace, "Failed to start bean 'relayFlow';", "nested exception is", bie,
			"Failed to initialize Azure ServiceBus EntityClient;", "nested exception is", root.typ + ":", root.msg}
	}

	rec("INFO", "c.e.relay.RelayApplication", "Starting RelayApplication v1.4.2 using Java 17.0.9 with PID 1")
	rec("INFO", "c.e.relay.RelayApplication", "The following 1 profile is active: \"lab\"")
	rec("INFO", "o.s.b.w.embedded.tomcat.TomcatWebServer", "Tomcat initialized with port(s): 8080 (http)")
	rec("INFO", "w.s.c.ServletWebServerApplicationContext", "Root WebApplicationContext: initialization completed in 2345 ms")
	for i := 0; i < 96; i++ {
		rec("INFO", "o.s.i.config.IntegrationRegistrar", fmt.Sprintf("Registering bean definition 'relayHandler%d'", i))
	}
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Adding a subscriber to the error-channel")
	rec("INFO", "o.s.i.channel.PublishSubscribeChannel", "Channel 'application.errorChannel' has 1 subscriber(s).")
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Started bean paymentErrorHandler")
	rec("INFO", "o.s.i.dsl.IntegrationFlowBeanPostProcessor", "Started application integration flow")

	initFailure := "Exception encountered during context initialization - cancelling refresh attempt:"
	if l.oneLine {
		rec("WARN", "s.c.a.AnnotationConfigApplicationContext", initFailure+" "+chain("")[0])
	} else {
		rec("WARN", "s.c.a.AnnotationConfigApplicationContext", initFailure)
		for _, line := range chain("\n") {
			raw(line)
		}
	}
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Stopping application context")
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Removing subscriber from errorChannel")
	rec("INFO", "o.s.i.channel.PublishSubscribeChannel", "Channel 'application.errorChannel' has 0 subscriber(s).")
	rec("WARN", "o.s.s.c.ThreadPoolTaskExecutor", "Timed out waiting for executor to terminate")
	rec("WARN", "i.m.core.instrument.internal.DefaultGauge", "Failed to apply value function for gauge")
	if l.oneLine {
		raw("org.springframework.beans.factory.BeanCreationNotAllowedException: Singleton bean creation not allowed while the factory is in destruction.")
	} else {
		raw("org.springframework.beans.factory.BeanCreationNotAllowedException:")
		raw("Singleton bean creation not allowed while the factory is in destruction.")
	}
	frames(6, "org.springframework.beans.factory.support")
	rec("INFO", "o.s.b.w.embedded.tomcat.TomcatWebServer", "Stopping service [Tomcat]")
	rec("ERROR", "o.s.boot.SpringApplication", "Application run failed")
	if l.oneLine {
		raw(chain("")[0])
	} else {
		raw("org.springframework.context.ApplicationContextException:")
		raw("Failed to start bean 'relayFlow'")
	}
	frames(8, "org.springframework.context.support")
	if l.oneLine {
		raw("Caused by: org.springframework.beans.factory.BeanInitializationException: Failed to initialize Azure ServiceBus EntityClient")
	} else {
		raw("Caused by:")
		raw("org.springframework.beans.factory.BeanInitializationException:")
		raw("Failed to initialize Azure ServiceBus EntityClient")
	}
	frames(8, "com.example.relay.messaging")
	raw(l.indent + "... 14 common frames omitted")
	if l.oneLine {
		raw("Caused by: " + root.typ + ": " + root.msg)
	} else {
		raw("Caused by:")
		raw(root.typ + ":")
		raw(root.msg)
	}
	frames(9, "com.example.vendor.client")
	raw(l.indent + "... 22 common frames omitted")
	for len(out) < 200 {
		rec("INFO", "c.e.relay.ShutdownReporter", fmt.Sprintf("Released resource pool %d", len(out)))
	}
	return out[:200]
}

// unseenRoots are invented exception types in standalone and chained
// positions; no production rule names them.
var unseenRoots = []struct {
	root      springRoot
	condition string
	subject   string
}{
	{springRoot{"com.example.inventory.InventoryPartitionUnavailableException", "Inventory partition is unavailable."},
		"unavailable", "inventory_partition"},
	{springRoot{"com.example.payment.CustomSettlementException", "Settlement profile is unavailable for the requested region."},
		"unavailable", ""},
	{springRoot{"org.example.framework.NewDependencyException", "Required downstream resource was not found."},
		"not_found", ""},
	{springRoot{"CustomPipelineFailure", "Processing stage failed to initialize."}, "", ""},
	{springRoot{"net.synthetic.ledger.v2.QuarantinedJournalError", "Journal segment 7 cannot be opened."}, "", ""},
	{springRoot{"io.fixture.zeta.WidgetRegistryTimeoutException", "Widget registry did not answer."}, "timed_out", "widget_registry"},
}

// variants are the deterministic layouts each fixture is checked in.
func variants() []springLayout {
	var out []springLayout
	for i, oneLine := range []bool{false, true} {
		for j, indent := range []string{"\t", "    ", "  "} {
			for k, pad := range []string{"  ", " ", "   "} {
				out = append(out, springLayout{oneLine: oneLine, indent: indent, pad: pad, second: 7*i + 3*j + k})
			}
		}
	}
	return out
}

func stampAll(lines []string) string {
	var b strings.Builder
	for i, l := range lines {
		b.WriteString(stamp(i, l))
	}
	return b.String()
}
