// Copyright Elven Observability.
// SPDX-License-Identifier: Apache-2.0

package elvenprivacyprocessor

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const unsafeURLQuery = "[REDACTED:url_query]"

func isURLQueryKey(key string) bool {
	switch normalizedKey(key) {
	case "urlquery", "httpquery", "httpurlquery", "urlqueryparams":
		return true
	}
	return false
}

// Preserve explicitly typed technical values and approved parameter names.
// No arbitrary key or value can cross this boundary, including a percent-
// encoded key, opaque cursor, search term, identifier, or access token.
func safeURLQuery(raw string) string {
	if len(raw) > 4096 || !utf8.ValidString(raw) {
		return unsafeURLQuery
	}
	if raw == unsafeURLQuery || raw == mask {
		return raw
	}
	parsed, err := url.ParseQuery(strings.TrimPrefix(raw, "?"))
	if err != nil {
		return unsafeURLQuery
	}
	var parts []string
	for key, values := range parsed {
		value := "?"
		switch key {
		case "page", "limit", "offset", "size", "page_size", "pageSize", "skip", "take":
			if len(values) == 1 && len(values[0]) >= 1 && len(values[0]) <= 6 &&
				strings.Trim(values[0], "0123456789") == "" {
				number, err := strconv.ParseUint(values[0], 10, 32)
				if err == nil {
					value = strconv.FormatUint(number, 10)
				}
			}
		case "sort", "order", "direction", "sortDirection":
			if len(values) == 1 {
				switch strings.ToLower(values[0]) {
				case "asc", "desc", "created_at", "updated_at", "name", "price":
					value = strings.ToLower(values[0])
				}
			}
		case "q", "query", "filter", "search", "cursor", "fields", "expand", "cpf", "cnpj", "email",
			"card", "card_number", "cvv", "token", "access_token", "password":
			// Preserve presence, never the value.
		default:
			continue
		}
		parts = append(parts, key+"="+value)
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}
