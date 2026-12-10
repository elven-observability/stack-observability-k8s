package elvenprivacyprocessor

import (
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

func TestOpaquePasswordResetPathKeepsPrefixAndTypedQuery(t *testing.T) {
	const secret = "SYNTHETIC_PATH_PASSWORD_RESET_CBH_9ec1"
	for _, fixture := range []struct{ field, input, prefix string }{
		{"url.full", "https://checkout.example.invalid/password-reset/" + secret + "?page=1&token=" + secret,
			"https://checkout.example.invalid/password-reset/"},
		{"http.url", "https://checkout.example.invalid/%2570assword-reset/" + secret + "%2Fsuffix?page=1",
			"https://checkout.example.invalid/password-reset/"},
		{"http.target", "/password-reset/confirm/" + secret + "?page=1", "/password-reset/confirm/"},
		{"url.path", "/password-reset/" + secret + "?page=1", "/password-reset/"},
		{"url.path", "/password-reset/" + secret, "/password-reset/"},
	} {
		s := sanitizer{config: *defaultConfig(), remaining: 100}
		attrs := pcommon.NewMap()
		attrs.PutStr(fixture.field, fixture.input)
		s.attributes(attrs)
		value, _ := attrs.Get(fixture.field)
		output := value.Str()
		noPrivate(t, output, secret, "suffix")
		if !strings.HasPrefix(output, fixture.prefix) || !strings.Contains(output, "REDACTED") {
			t.Errorf("typed auth path lost its safe prefix or missing mask: %q", output)
		}
		if strings.Contains(fixture.input, "page=1") && !strings.Contains(output, "page=1") {
			t.Errorf("safe URL query value lost: %q", output)
		}
		s.attributes(attrs)
		if got, _ := attrs.Get(fixture.field); got.Str() != output {
			t.Errorf("typed auth path not idempotent: %q -> %q", output, got.Str())
		}
	}
}

func TestAuthPathProjectionKeepsExplicitRoutesAndOrdinaryIDs(t *testing.T) {
	for _, route := range []string{"/checkout/premium", "/password-reset/status", "/password-reset/{token:guid?}"} {
		if got := safeHTTPRoute(route); got != route {
			t.Errorf("safe route changed: %q -> %q", route, got)
		}
	}
	if got := safeHTTPRoute("/password-reset/SYNTHETIC_OPAQUE_RECORD"); got != unsafeHTTPRoute {
		t.Error("raw credential-like path is not a valid framework route")
	}
	if got := redactText("failure https://checkout.example.invalid/magic-link/SYNTHETIC_PRIVATE"); strings.Contains(got, "SYNTHETIC_PRIVATE") {
		t.Error("opaque credential in an embedded auth URL survived")
	}
	for _, path := range []string{"/checkout/premium", "/password-reset/status", "/catalog/token/available"} {
		if got := redactTypedAuthURL(path); got != path {
			t.Errorf("noncredential path changed: %q -> %q", path, got)
		}
	}
}
