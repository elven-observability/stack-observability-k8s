package elvenprivacyprocessor

import (
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

func TestURLQueryKeepsTechnicalContextAndMasksSensitiveValues(t *testing.T) {
	raw := "page=2&limit=20&sort=DESC&q=alice%40example.invalid&cpf=12345678909&card=4111111111111111" +
		"&access_token=LAB_PRIVATE&raw_PRIVATE_NAME=secret&offset=0"
	want := "access_token=?&card=?&cpf=?&limit=20&offset=0&page=2&q=?&sort=desc"
	output := safeURLQuery(raw)
	if output != want || safeURLQuery(output) != want {
		t.Fatalf("query projection mismatch: %q", output)
	}
}

func TestURLQueryNoUnsafePassThrough(t *testing.T) {
	for raw, want := range map[string]string{
		"page=2&page=4111111111111111":                 "page=?",
		"page=%zz":                                     unsafeURLQuery,
		"page=2;cpf=12345678909":                       unsafeURLQuery,
		"page=2%26token%3Dprivate":                     "page=?",
		"%2570age=1&arbitrary.private=PII":             "",
		"page=%FF":                                     "page=?",
		"order=private&cursor=eyJsecret&direction=ASC": "cursor=?&direction=asc&order=?",
	} {
		if got := safeURLQuery(raw); got != want {
			t.Errorf("query projection mismatch for %q: %q", raw, got)
		}
	}
}

func TestQueryProjectionOnOTLPAndNestedLogAttributes(t *testing.T) {
	s := sanitizer{config: *defaultConfig(), remaining: 100}
	attrs := pcommon.NewMap()
	attrs.PutStr("url.query", "page=2&token=secret")
	attrs.PutStr("http.route", "/checkout")
	attrs.PutStr("authorization", "secret")
	s.attributes(attrs)
	for key, expected := range map[string]string{
		"url.query": "page=2&token=?", "http.route": "/checkout", "authorization": mask,
	} {
		value, ok := attrs.Get(key)
		if !ok || value.Str() != expected {
			t.Fatalf("attribute %s did not preserve its safe value", key)
		}
	}
	nested := s.native(map[string]any{"url.query": "limit=25&email=private"}, 0, "").(map[string]any)
	if nested["url.query"] != "email=?&limit=25" {
		t.Fatalf("nested log field lost its safe context")
	}
}

func TestSQLWithSensitiveColumnNamesPreservesBooleanStructure(t *testing.T) {
	s := sanitizer{config: *defaultConfig(), remaining: 100}
	input := "SELECT order_id FROM orders WHERE cpf='123.456.789-09' AND card='4111111111111111' OR order_id=314159"
	want := "SELECT order_id FROM orders WHERE cpf = ? AND card = ? OR order_id = ?"
	if got := s.sql(input); got != want || s.sql(got) != want {
		t.Fatalf("SQL predicates should remain intact with placeholders: %q", got)
	}
}
