// Copyright Elven Observability
// SPDX-License-Identifier: Apache-2.0

package elvenprivacyprocessor

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

func TestRouteTemplatesPreserveOptionalParametersAndRejectRawValues(t *testing.T) {
	for _, route := range []string{
		"/",
		"/api/v{version:apiVersion}/checkout/{orderId:guid?}",
		"my-controller/my-action/{id?}",
		"/users/:userID?",
		"/files/{**path}",
	} {
		s := sanitizer{config: *defaultConfig(), remaining: 100}
		attrs := pcommon.NewMap()
		attrs.PutStr("http.route", route)
		s.attributes(attrs)
		s.attributes(attrs)
		if value, ok := attrs.Get("http.route"); !ok || value.Str() != route {
			t.Errorf("lost valid route template %q: %q", route, value.Str())
		}
		if got := s.native(route, 0, "http.route"); got != route {
			t.Errorf("lost route in structured log %q: %q", route, got)
		}
	}
	for _, route := range []string{
		"/checkout/52998224725",
		"/checkout/2e0860de-dd61-467b-9deb-55316123d5c8",
		"/checkout/PRIVATE%40example.invalid",
		"/checkout?opaque_PRIVATE_QUERY_KEY=1",
		"/checkout/{customer=PRIVATE_DEFAULT}",
		"/checkout/{id:regex(PRIVATE_CONSTRAINT)}",
		"https://checkout.example.invalid/{id}",
	} {
		s := sanitizer{config: *defaultConfig(), remaining: 100}
		if got := s.native(route, 0, "http.route"); got != "[REDACTED:route]" {
			t.Errorf("raw or unsupported route passed: %q", got)
		}
	}
}

func TestEmbeddedURLsKeepOnlyTypedQueryContext(t *testing.T) {
	input := "request https://alice:PRIVATE_PASSWORD@store.example.invalid/orders" +
		"?page=%32&sort=DESC&token=PRIVATE_TOKEN&opaque_PRIVATE_QUERY_FIELD=arbitrary#PRIVATE_FRAGMENT completed"
	result := redactText(input)
	for _, private := range []string{"alice", "PRIVATE_PASSWORD", "PRIVATE_TOKEN", "PRIVATE_QUERY_FIELD", "arbitrary", "PRIVATE_FRAGMENT"} {
		if strings.Contains(result, private) {
			t.Errorf("URL private value or key survived: %q", result)
		}
	}
	for _, keep := range []string{"store.example.invalid/orders", "page=2", "sort=desc", "token=", " completed"} {
		if !strings.Contains(result, keep) {
			t.Errorf("URL lost technical context %q: %q", keep, result)
		}
	}
	if got := redactText(result); got != result {
		t.Fatalf("embedded URL is not idempotent: %q -> %q", result, got)
	}
}

func TestOTLPShowsTheMatchedRouteOnGenericHTTPSpanNames(t *testing.T) {
	processor := privacyProcessor{config: *defaultConfig()}
	traces := ptrace.NewTraces()
	scope := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
	const route = "/checkout/{id:int?}"
	traceID := pcommon.TraceID{0: 1, 15: 1}
	cases := []struct{ name, want string }{
		{"POST", "POST " + route},
		{"POST " + route, "POST " + route},
		{"checkout.authorization", "checkout.authorization"},
	}
	for i, c := range cases {
		span := scope.Spans().AppendEmpty()
		span.SetTraceID(traceID)
		span.SetSpanID(pcommon.SpanID{0: byte(i + 1)})
		span.SetName(c.name)
		span.SetKind(ptrace.SpanKindServer)
		span.Attributes().PutStr("http.route", route)
		span.Attributes().PutStr("http.request.method", "POST")
	}
	processed, err := processor.processTraces(context.Background(), traces)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := (&ptrace.ProtoMarshaler{}).MarshalTraces(processed)
	if err != nil {
		t.Fatal(err)
	}
	out, err := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(wire)
	if err != nil {
		t.Fatal(err)
	}
	spans := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	for i, c := range cases {
		span := spans.At(i)
		got, _ := span.Attributes().Get("http.route")
		if span.Name() != c.want || got.Str() != route || span.TraceID() != traceID {
			t.Errorf("resolved route or correlation lost in case %d: %q / %q", i, span.Name(), got.Str())
		}
	}
}

func TestKafkaAndHTTPPayloadsArePrivateButTypedMetadataIsUseful(t *testing.T) {
	s := sanitizer{config: *defaultConfig(), remaining: 100}
	attrs := pcommon.NewMap()
	for key, value := range map[string]string{
		"messaging.destination.name":         "checkout.commands",
		"messaging.operation.name":           "publish",
		"messaging.destination.partition.id": "3",
		"http.request.method":                "POST",
		"kafka.message.key":                  "PRIVATE_KEY",
		"messaging.kafka.message_key":        "PRIVATE_LEGACY_KEY",
		"messaging.message.body.content":     "PRIVATE_BODY",
		"messaging.message.payload":          "PRIVATE_PAYLOAD",
		"kafka.message.headers.fake":         "PRIVATE_HEADER",
		"http.response.body.content":         "PRIVATE_RESPONSE",
		"http.request.body.size":             "PRIVATE_MALFORMED_SIZE",
	} {
		attrs.PutStr(key, value)
	}
	// A valid long offset is a counter, not a CPF; typed values remain ints.
	attrs.PutInt("kafka.offset", 52998224725)
	attrs.PutInt("messaging.message.body.size", 2048)
	attrs.PutInt("http.response.body.size", 136)
	attrs.PutInt("http.response.status_code", 202)
	s.attributes(attrs)
	s.attributes(attrs)
	for _, key := range []string{"kafka.message.key", "messaging.kafka.message_key", "messaging.message.body.content",
		"messaging.message.payload", "kafka.message.headers.fake", "http.response.body.content", "http.request.body.size"} {
		if got, _ := attrs.Get(key); got.Str() != mask {
			t.Errorf("sensitive attribute %s retained a raw value", key)
		}
	}
	for key, want := range map[string]int64{
		"kafka.offset": 52998224725, "messaging.message.body.size": 2048,
		"http.response.body.size": 136, "http.response.status_code": 202,
	} {
		if got, _ := attrs.Get(key); got.Type() != pcommon.ValueTypeInt || got.Int() != want {
			t.Errorf("typed technical measurement %s lost its numeric value", key)
		}
	}
	for key, want := range map[string]string{
		"messaging.destination.name": "checkout.commands", "messaging.operation.name": "publish",
		"messaging.destination.partition.id": "3", "http.request.method": "POST",
	} {
		if got, _ := attrs.Get(key); got.Str() != want {
			t.Errorf("technical context %s lost", key)
		}
	}
	log := redactText(`topic=checkout.commands kafka.message.key="PRIVATE_SAMPLE" messaging.operation.name=publish`)
	if strings.Contains(log, "PRIVATE_SAMPLE") || !strings.Contains(log, "messaging.operation.name=publish") {
		t.Fatalf("free-form logging violated Kafka privacy or lost the operation: %q", log)
	}
}
