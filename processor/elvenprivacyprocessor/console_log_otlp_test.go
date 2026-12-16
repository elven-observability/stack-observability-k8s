// Copyright Elven Observability
// SPDX-License-Identifier: Apache-2.0

package elvenprivacyprocessor

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
)

func TestContainerConsoleNumericPrefixKeepsUsefulBodyThroughTwoPrivacyPasses(t *testing.T) {
	const private = "SYNTHETIC_CHECKOUT_PASSWORD"
	const email = "synthetic.buyer@example.invalid"
	const cpf = "529.982.247-25"
	const card = "4111 1111 1111 1111"
	const input = "[200] checkout accepted password=" + private + " email=" + email + " cpf=" + cpf + " card=" + card + " latency=42ms result=approved"
	const want = "[200] checkout accepted password=[REDACTED] email=[REDACTED] cpf=[REDACTED] card=[REDACTED] latency=42ms result=approved"

	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			logs := plog.NewLogs()
			record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			record.Attributes().PutStr("log.iostream", stream)
			record.Attributes().PutStr("log.file.path", "/var/log/pods/demo_checkout_66aa0842-e08b-403e-9705-8401c29ff339/checkout/0.log")
			record.Attributes().PutInt("http.response.status_code", 200)
			record.SetTraceID(pcommon.TraceID{1, 2, 3})
			record.SetSeverityNumber(plog.SeverityNumberInfo)
			record.Body().SetStr(input)

			for _, stage := range []string{"node", "gateway"} {
				if _, err := testProcessor().processLogs(context.Background(), logs); err != nil {
					t.Fatal(err)
				}
				wire, err := (&plog.ProtoMarshaler{}).MarshalLogs(logs)
				if err != nil {
					t.Fatal(err)
				}
				noPrivate(t, string(wire), private, email, cpf, card)
				logs, err = (&plog.ProtoUnmarshaler{}).UnmarshalLogs(wire)
				if err != nil {
					t.Fatal(err)
				}
				record := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
				if got := record.Body().Str(); got != want {
					t.Fatalf("%s body = %q, want %q", stage, got, want)
				}
				if record.TraceID() != (pcommon.TraceID{1, 2, 3}) || record.SeverityNumber() != plog.SeverityNumberInfo {
					t.Fatalf("%s changed log correlation or severity", stage)
				}
			}
		})
	}
}

func TestContainerConsoleLeadingRedactionsSurviveGatewayReplay(t *testing.T) {
	const email = "leading.synthetic@example.invalid"
	const cpf = "529.982.247-25"
	const secret = "SYNTHETIC_CHECKOUT_REPLAY_PASSWORD"
	const input = "[200] " + email + " " + cpf + " checkout accepted password=" + secret + " result=approved"
	const want = "[200] [REDACTED] [REDACTED] checkout accepted password=[REDACTED] result=approved"
	logs := plog.NewLogs()
	record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	record.Attributes().PutStr("log.iostream", "stdout")
	record.Attributes().PutStr("log.file.path", "/var/log/pods/demo_uid/checkout/0.log")
	record.Body().SetStr(input)

	for _, stage := range []string{"node", "gateway"} {
		if _, err := testProcessor().processLogs(context.Background(), logs); err != nil {
			t.Fatal(err)
		}
		wire, err := (&plog.ProtoMarshaler{}).MarshalLogs(logs)
		if err != nil {
			t.Fatal(err)
		}
		noPrivate(t, string(wire), email, cpf, secret)
		logs, err = (&plog.ProtoUnmarshaler{}).UnmarshalLogs(wire)
		if err != nil {
			t.Fatal(err)
		}
		if got := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Str(); got != want {
			t.Fatalf("%s body = %q, want %q", stage, got, want)
		}
	}
}

func TestContainerConsoleNumericPrefixDoesNotChangeFailClosedBoundaries(t *testing.T) {
	const secret = "SYNTHETIC_PRIVATE_BOUNDARY"
	for _, tc := range []struct {
		name, input, want string
		container, strict bool
	}{
		{"unattributed OTLP", "[200] checkout password=" + secret, "[REDACTED:json]", false, false},
		{"strict container", "[200] checkout password=" + secret, mask, true, true},
		{"valid array", `[200, {"password":"` + secret + `"}]`, `[200,{"password":"[REDACTED]"}]`, true, false},
		{"malformed JSON", `[200, {"password":"` + secret + `"`, "[REDACTED:json]", true, false},
		{"array followed by prose", "[200, 201] checkout password=" + secret, "[REDACTED:json]", true, false},
		{"array followed by scalar", "[200] true password=" + secret, "[REDACTED:json]", true, false},
		{"array followed by incomplete scalar and punctuation", "[200] false," + secret, "[REDACTED:json]", true, false},
		{"array followed by scalar and object", `[200] null{"password":"` + secret + `"}`, "[REDACTED:json]", true, false},
		{"structured suffix", `[200] {"password":"` + secret + `"`, "[REDACTED:json]", true, false},
		{"existing marker still sanitizes the whole suffix", "[200] [REDACTED] checkout password=" + secret + " result=approved",
			"[200] [REDACTED] checkout password=[REDACTED] result=approved", true, false},
		{"marker attached to otherwise clear text", "[200] [REDACTED]checkout password=" + secret, "[REDACTED:json]", true, false},
		{"marker attached to an opaque value", "[200] [REDACTED]" + secret + " checkout accepted", "[REDACTED:json]", true, false},
		{"non-generic marker", "[200] [REDACTED:encoding] checkout password=" + secret, "[REDACTED:json]", true, false},
		{"marker followed by object", `[200] [REDACTED] {"password":"` + secret + `"}`, "[REDACTED:json]", true, false},
		{"marker followed by array", `[200] [REDACTED] ["` + secret + `"]`, "[REDACTED:json]", true, false},
		{"marker followed by scalar control", "[200] [REDACTED] null," + secret, "[REDACTED:json]", true, false},
		{"no separator", "[200]password=" + secret, "[REDACTED:json]", true, false},
		{"short numeric prefix", "[42] checkout password=" + secret, "[REDACTED:json]", true, false},
		{"number outside HTTP status range", "[600] checkout password=" + secret, "[REDACTED:json]", true, false},
		{"long numeric prefix", "[123456] checkout password=" + secret, "[REDACTED:json]", true, false},
		{"oversized log", "[200] checkout password=" + strings.Repeat(secret, 64), "[REDACTED:limit]", true, false},
		{"ambiguous quoted password", `[200] checkout failed password="unclosed ` + secret + " result=approved", "[200] checkout failed password=[REDACTED]", true, false},
		{"ambiguous raw header", "[200] checkout failed Cookie: sid=one; other=" + secret, "[200] checkout failed Cookie: [REDACTED]", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := plog.NewLogs()
			record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			if tc.container {
				record.Attributes().PutStr("log.iostream", "stdout")
				record.Attributes().PutStr("log.file.path", "/var/log/pods/demo_uid/checkout/0.log")
			}
			record.Body().SetStr(tc.input)
			p := testProcessor()
			p.config.MaxStringBytes = 1024
			if tc.strict {
				p.config.LogBodyMode = "strict"
			}
			if _, err := p.processLogs(context.Background(), logs); err != nil {
				t.Fatal(err)
			}
			got := record.Body().Str()
			noPrivate(t, got, secret)
			if got != tc.want {
				t.Fatalf("body = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestContainerConsoleNumericPrefixDoesNotReclassifyNonStringBodies(t *testing.T) {
	const private = "SYNTHETIC_NESTED_CREDENTIAL"
	logs := plog.NewLogs()
	record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	record.Attributes().PutStr("log.iostream", "stderr")
	record.Attributes().PutStr("log.file.path", "/var/log/pods/demo_uid/checkout/0.log")
	structured := record.Body().SetEmptyMap()
	structured.PutInt("http.response.status_code", 200)
	structured.PutStr("message", "[200] checkout accepted")
	structured.PutStr("password", private)
	if _, err := testProcessor().processLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	if record.Body().Type() != pcommon.ValueTypeMap {
		t.Fatal("typed structured body was reclassified as console prose")
	}
	if status, ok := record.Body().Map().Get("http.response.status_code"); !ok || status.Int() != 200 {
		t.Fatal("numeric status was not preserved")
	}
	if password, ok := record.Body().Map().Get("password"); !ok || password.Str() != mask {
		t.Fatal("typed password retained a private value")
	}
	if message, ok := record.Body().Map().Get("message"); !ok || message.Str() != "[REDACTED:json]" {
		t.Fatal("numeric console framing escaped the top-level body")
	}
}
