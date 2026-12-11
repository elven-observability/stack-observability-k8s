// Copyright Elven Observability
// SPDX-License-Identifier: Apache-2.0

package elvenprivacyprocessor

import (
	"regexp"
	"strings"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

const unsafeHTTPRoute = "[REDACTED:route]"

var (
	// Recognize bounded .NET/Gin/Express-style route templates. Literal
	// whitespace, values/defaults, URL fragments/query strings, regex
	// constraints and encoded data do not belong in this projection.
	httpRouteTemplate = regexp.MustCompile(`^(?:[/\p{L}\p{N}._~+-]+|\{(?:\*{1,2})?[A-Za-z_][A-Za-z0-9_]{0,63}(?::[A-Za-z][A-Za-z0-9_]{0,31})?\??\}|:[A-Za-z_][A-Za-z0-9_]{0,63}\??)+$`)
	opaqueRouteID     = regexp.MustCompile(`(?i)(?:^|/)(?:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[a-f0-9]{20,})(?:/|$)`)
)

func isHTTPRouteKey(key string) bool { return normalizedKey(key) == "httproute" }

func safeHTTPRoute(route string) string {
	if route == "" || route == mask || route == unsafeHTTPRoute {
		return route
	}
	// Do not synthesize a route from url.path. Only preserve the SDK's
	// provided template when the shape is supported and no recognizable
	// raw identifier or PII survives normalization.
	if len(route) > 2048 || !httpRouteTemplate.MatchString(route) || jwtPattern.MatchString(route) ||
		opaqueRouteID.MatchString(route) {
		return unsafeHTTPRoute
	}
	normalized := normalizeUnicode(route)
	if redactNumbers(normalized) != normalized {
		return unsafeHTTPRoute
	}
	segments := strings.Split(normalized, "/")
	if i := authCredentialSuffix(segments); i >= 0 &&
		!strings.HasPrefix(segments[i], "{") && !strings.HasPrefix(segments[i], ":") {
		return unsafeHTTPRoute
	}
	return route
}

func httpServerSpanName(current string, attrs pcommon.Map, maxBytes int) (string, bool) {
	methodAttr, hasMethod := attrs.Get("http.request.method")
	routeAttr, hasRoute := attrs.Get("http.route")
	if !hasMethod || !hasRoute || methodAttr.Type() != pcommon.ValueTypeStr || routeAttr.Type() != pcommon.ValueTypeStr {
		return "", false
	}
	method, route := methodAttr.Str(), routeAttr.Str()
	switch method {
	case "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "QUERY", "TRACE":
	default:
		return "", false
	}
	// Fill the standard generic method name from the matched framework route.
	// Keep custom span names on the ordinary sanitizer path, and do not count
	// the URL path or arbitrary suffixes as trusted normalized routes.
	if len(method)+1+len(route) > maxBytes || route == "" || route == mask ||
		safeHTTPRoute(route) != route || route == unsafeHTTPRoute ||
		(current != method && current != method+" "+route) {
		return "", false
	}
	return method + " " + route, true
}

func diagnosticCountKey(key string) bool {
	switch normalizedKey(key) {
	case "kafkaoffset", "messagingkafkaoffset", "messagingkafkamessageoffset", "messagingbatchmessagecount",
		"messagingmessagebodysize", "messagingmessageenvelopesize", "httprequestbodysize", "httpresponsebodysize":
		return true
	default:
		return false
	}
}

// The input is already in normalizedKey form. Keep topic/destination, operation,
// partition and status metadata out of this denylist. In typed contexts the
// exact, nonnegative numeric size fields are projected before this rule.
func privatePayloadKey(key string) bool {
	for _, prefix := range []string{
		"kafkamessagekey", "kafkamessageheader", "kafkamessagebody", "kafkamessagevalue", "kafkamessagepayload", "kafkaheader",
		"messagingkafkamessagekey", "messagingkafkamessageheader", "messagingkafkamessagebody", "messagingkafkamessagevalue",
		"messagingkafkamessagepayload", "messagingkafkaheader", "messagingmessagekey", "messagingmessageheader",
		"messagingmessagebody", "messagingmessagevalue", "messagingmessagepayload", "messagingheader",
		"httprequestbody", "httpresponsebody", "requestbody", "responsebody",
	} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}
