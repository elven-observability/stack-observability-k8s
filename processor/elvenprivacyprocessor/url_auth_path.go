// Copyright Elven Observability
// SPDX-License-Identifier: Apache-2.0

package elvenprivacyprocessor

import (
	"net/url"
	"strings"
)

func isHTTPURLField(key string) bool {
	// Avoid inspecting the value on a non-HTTP attribute.
	switch normalizedKey(key) {
	case "urlpath", "urlfull", "httpurl", "httptarget", "httprequesturl", "httprequesttarget":
		return true
	default:
		return false
	}
}

// authCredentialSuffix recognizes only explicit recovery/authentication
// route families. Ordinary catalog/product IDs and query projection are not
// changed. Everything after the known route/action prefix is opaque: decoded
// slash characters can be part of the credential.
func authCredentialSuffix(parts []string) int {
	for i, part := range parts {
		switch authPathLabel(part) {
		case "password-reset", "reset-password", "email-verification", "verify-email",
			"magic-link", "activation-token", "invitation-token", "invite-token":
		default:
			continue
		}
		for i++; i < len(parts) && parts[i] == ""; i++ {
		}
		if i >= len(parts) {
			return -1
		}
		// Known static action leaves never disclose credentials. If an opaque
		// value follows a static action, preserve only the action/prefix.
		switch parts[i] {
		case "start", "request", "confirm", "complete", "status":
			for i++; i < len(parts) && parts[i] == ""; i++ {
			}
		}
		if i < len(parts) {
			return i
		}
		return -1
	}
	return -1
}

func authPathLabel(part string) string {
	// Only classify the static segment, not the credential. Match bounded
	// percent-encoded route names as well as the normal decoded names.
	if len(part) > 128 {
		return ""
	}
	for range 3 {
		decoded, err := url.PathUnescape(part)
		if err != nil || decoded == part {
			break
		}
		part = decoded
	}
	return strings.ToLower(normalizeUnicode(part))
}

func maskAuthURLPath(u *url.URL) bool {
	parts := strings.Split(u.Path, "/")
	i := authCredentialSuffix(parts)
	if i < 0 {
		return false
	}
	u.Path = strings.Join(append(parts[:i:i], textMask), "/")
	u.RawPath = ""
	return true
}

func redactTypedAuthURL(input string) string {
	u, err := url.Parse(input)
	if err != nil {
		path, _, _ := strings.Cut(input, "?")
		path, _, _ = strings.Cut(path, "#")
		if authCredentialSuffix(strings.Split(path, "/")) >= 0 {
			return "[REDACTED:url]"
		}
		return input
	}
	if !maskAuthURLPath(u) {
		return input
	}
	// Also apply the existing userinfo/query/fragment projection; never
	// transiently emit the URL with only the path changed.
	return sanitizeURL(u.String())
}
