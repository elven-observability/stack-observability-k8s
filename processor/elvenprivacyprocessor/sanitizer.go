// Copyright Elven Observability
// SPDX-License-Identifier: Apache-2.0

package elvenprivacyprocessor

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

const mask = "[REDACTED]"

type sanitizer struct {
	config    Config
	remaining int
}

func isMarker(v string) bool {
	switch v {
	case mask, "[REDACTED:limit]", "[REDACTED:json]", "[REDACTED:sql]", "[REDACTED:bytes]", "[REDACTED:encoding]", "[REDACTED:redis]", unsafeHTTPRoute, unsafeURLQuery:
		return true
	default:
		return isRedisDiagnosticMarker(v)
	}
}

// text canonicalizes bounded encoded/structured strings before redaction. JSON
// remains JSON, rather than regex-replacing fragments of its escaped grammar.
func (s *sanitizer) text(input string, depth int) string {
	return s.textValue(input, depth, false)
}

func (s *sanitizer) textValue(input string, depth int, stacktrace bool) string {
	if isMarker(input) {
		return input
	}
	if depth > s.config.MaxDepth || len(input) > s.config.MaxStringBytes {
		return "[REDACTED:limit]"
	}
	if !utf8.ValidString(input) {
		return "[REDACTED:encoding]"
	}
	// Parse JSON grammar before decoding textual escapes. Unescaping a quote
	// inside a valid JSON string first could destroy its structure or orphan
	// part of a credential. Nested JSON strings recurse through native().
	decoded := input
	if !looksLikeJSON(input) {
		var ok bool
		decoded, ok = decodeTextLayers(input)
		if !ok || !utf8.ValidString(decoded) {
			return "[REDACTED:encoding]"
		}
	}
	if len(decoded) > s.config.MaxStringBytes {
		return "[REDACTED:limit]"
	}
	if isMarker(decoded) {
		return decoded
	}
	if looksLikeJSON(decoded) {
		if !s.jsonDepthAllowed(decoded, depth) {
			return "[REDACTED:limit]"
		}
		decoder := json.NewDecoder(strings.NewReader(decoded))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			return "[REDACTED:json]"
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			return "[REDACTED:json]"
		}
		result := s.native(value, depth+1, "")
		encoded, err := json.Marshal(result)
		if err != nil || len(encoded) > s.config.MaxStringBytes {
			return "[REDACTED:limit]"
		}
		return string(encoded)
	}
	return redactTextValue(decoded, stacktrace)
}

func looksLikeJSON(input string) bool {
	v := strings.TrimSpace(input)
	if v == "" || isMarker(v) {
		return false
	}
	if v[0] == '{' {
		return true
	}
	if v[0] == '"' {
		return strings.HasSuffix(v, "\"") || strings.HasPrefix(v, "\"{\\\"")
	}
	if v[0] != '[' {
		return false
	}
	rest := strings.TrimSpace(v[1:])
	if rest == "" {
		return true
	}
	if strings.ContainsRune("[{\"-]", rune(rest[0])) {
		return true
	}
	if rest[0] >= '0' && rest[0] <= '9' {
		// A conventional [YYYY-MM-DD ...] log prefix is not a JSON array.
		if len(rest) > 7 && rest[4] == '-' && rest[7] == '-' {
			return false
		}
		return true
	}
	return strings.HasPrefix(rest, "true") || strings.HasPrefix(rest, "false") || strings.HasPrefix(rest, "null")
}

func (s *sanitizer) jsonDepthAllowed(input string, initial int) bool {
	depth, quoted, escaped := initial, false, false
	for _, r := range input {
		if quoted {
			if escaped {
				escaped = false
			} else if r == '\\' {
				escaped = true
			} else if r == '"' {
				quoted = false
			}
			continue
		}
		switch r {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > s.config.MaxDepth {
				return false
			}
		case '}', ']':
			depth--
		}
	}
	return true // json.Decoder is the authoritative syntax validator.
}

func (s *sanitizer) sql(input string) string {
	if isMarker(input) {
		return input
	}
	if len(input) > s.config.MaxStringBytes || !utf8.ValidString(input) {
		return "[REDACTED:limit]"
	}
	decoded, ok := decodeTextLayers(input)
	if !ok {
		return "[REDACTED:encoding]"
	}
	result, ok := sanitizeSQL(decoded)
	if !ok {
		return "[REDACTED:sql]"
	}
	// The lexer already stripped literals and comments. The free-text
	// key/value pass would misread "cpf = ? AND ..." as a log field and
	// swallow the SQL operator. Keep structure while still screening PII
	// patterns that can appear in identifiers.
	result = emailPattern.ReplaceAllString(result, textMask)
	result = jwtPattern.ReplaceAllString(result, textMask)
	return redactNumbers(result)
}

func (s *sanitizer) key(input string, index int) string {
	if len(input) > s.config.MaxStringBytes || !utf8.ValidString(input) || redactText(input) != input {
		return fmt.Sprintf("elven.redacted_key_%d", index)
	}
	return input
}

func (s *sanitizer) attributes(input pcommon.Map) {
	output := pcommon.NewMap()
	if input.Len() > s.config.MaxCollectionItems {
		output.PutStr("elven.redaction", "[REDACTED:limit]")
	} else {
		s.mapInto(input, output, 0)
	}
	output.CopyTo(input)
}

func (s *sanitizer) mapInto(input, output pcommon.Map, depth int) {
	redis := redisAttributes(input)
	index := 0
	input.Range(func(key string, value pcommon.Value) bool {
		cleanKey := s.key(key, index)
		redactedKey := cleanKey != key
		index++
		if _, duplicate := output.Get(cleanKey); duplicate {
			// PII-containing field names can canonicalize to the same key. Never
			// retain either raw key or overwrite an earlier operational field.
			cleanKey = fmt.Sprintf("elven.redacted_key_%d", index)
			for {
				if _, exists := output.Get(cleanKey); !exists {
					break
				}
				index++
				cleanKey = fmt.Sprintf("elven.redacted_key_%d", index)
			}
		}
		if redactedKey {
			// A field keyed by an email, token or opaque encoded identity is
			// itself a sensitive section, including its associated value.
			output.PutStr(cleanKey, mask)
		} else if redis && redisDiagnostic(key) {
			if depth+1 > s.config.MaxDepth || s.remaining <= 0 {
				output.PutStr(cleanKey, "[REDACTED:limit]")
			} else {
				s.remaining--
				clean := mask
				if value.Type() == pcommon.ValueTypeStr && len(value.Str()) <= s.config.MaxStringBytes {
					clean = redisDiagnosticValue(key, value.Str())
				}
				output.PutStr(cleanKey, clean)
			}
		} else if redis && redisField(key) && !isSensitiveKey(key) {
			if depth+1 > s.config.MaxDepth || s.remaining <= 0 {
				output.PutStr(cleanKey, "[REDACTED:limit]")
			} else if value.Type() == pcommon.ValueTypeStr && len(value.Str()) <= s.config.MaxStringBytes {
				s.remaining--
				output.PutStr(cleanKey, redisOperation(value.Str()))
			} else {
				output.PutStr(cleanKey, "[REDACTED:redis]")
			}
		} else {
			s.value(value, output.PutEmpty(cleanKey), depth+1, key)
		}
		return true
	})
}

func (s *sanitizer) valueInPlace(input pcommon.Value, depth int, key string) {
	output := pcommon.NewValueEmpty()
	s.value(input, output, depth, key)
	output.CopyTo(input)
}

// logBody recognizes a bounded [HTTP status] prefix in plain-text container
// consoles. The common sanitizer still handles the entire message, including
// credentials. Do not relax the JSON classifier for attributes, application
// OTLP logs, structured data or malformed JSON candidates.
func (s *sanitizer) logBody(body pcommon.Value, attributes pcommon.Map) {
	if body.Type() == pcommon.ValueTypeStr {
		raw := body.Str()
		stream, _ := attributes.Get("log.iostream")
		path, _ := attributes.Get("log.file.path")
		if (stream.Str() == "stdout" || stream.Str() == "stderr") &&
			strings.HasPrefix(path.Str(), "/var/log/pods/") && strings.HasSuffix(path.Str(), ".log") &&
			len(raw) <= s.config.MaxStringBytes && utf8.ValidString(raw) {
			if prefix, message, ok := splitConsoleHTTPStatusPrefix(raw); ok {
				body.SetStr(message)
				s.valueInPlace(body, 0, "")
				clean := body.Str()
				if len(prefix)+len(clean) > s.config.MaxStringBytes {
					body.SetStr("[REDACTED:limit]")
				} else if !isMarker(clean) {
					body.SetStr(prefix + clean)
				}
				return
			}
		}
	}
	s.valueInPlace(body, 0, "")
}

func splitConsoleHTTPStatusPrefix(raw string) (prefix, message string, ok bool) {
	if len(raw) < 7 || raw[0] != '[' || raw[1] < '1' || raw[1] > '5' ||
		raw[2] < '0' || raw[2] > '9' || raw[3] < '0' || raw[3] > '9' ||
		raw[4] != ']' || (raw[5] != ' ' && raw[5] != '\t') {
		return "", "", false
	}
	message = strings.TrimLeft(raw[5:], " \t")
	prose := message
	// The node can already have masked one or more leading values. Recognize
	// the exact generic marker only as a separate token before ordinary prose.
	// It is framing evidence, not a reason to skip re-sanitizing the message.
	for strings.HasPrefix(prose, mask) {
		tail := prose[len(mask):]
		if tail == "" || (tail[0] != ' ' && tail[0] != '\t') {
			return "", "", false
		}
		prose = strings.TrimLeft(tail, " \t")
	}
	// Only ordinary textual console messages are reclassified. Do not reinterpret
	// array/object/string syntax or raw incomplete/encoded adjacent fragments.
	if prose == "" || !((prose[0] >= 'A' && prose[0] <= 'Z') ||
		(prose[0] >= 'a' && prose[0] <= 'z')) {
		return "", "", false
	}
	// Be conservative even when a JSON atom touches an unexpected delimiter.
	if strings.HasPrefix(prose, "null") || strings.HasPrefix(prose, "true") ||
		strings.HasPrefix(prose, "false") {
		return "", "", false
	}
	return raw[:len(raw)-len(message)], message, true
}

func isExceptionStackTraceKey(key string) bool {
	// Check only the stack field, never general log bodies, status, or messages.
	return strings.Contains(strings.ToLower(key), "stack") && normalizedKey(key) == "exceptionstacktrace"
}

func (s *sanitizer) value(input, output pcommon.Value, depth int, key string) {
	if diagnosticCountKey(key) {
		if depth > s.config.MaxDepth || s.remaining <= 0 {
			output.SetStr("[REDACTED:limit]")
			return
		}
		s.remaining--
		if input.Type() == pcommon.ValueTypeInt && input.Int() >= 0 {
			output.SetInt(input.Int())
		} else if input.Type() == pcommon.ValueTypeStr && isMarker(input.Str()) {
			output.SetStr(input.Str())
		} else {
			output.SetStr(mask)
		}
		return
	}
	if isURLQueryKey(key) {
		if depth > s.config.MaxDepth || s.remaining <= 0 {
			output.SetStr("[REDACTED:limit]")
			return
		}
		s.remaining--
		if input.Type() != pcommon.ValueTypeStr || len(input.Str()) > s.config.MaxStringBytes {
			output.SetStr(unsafeURLQuery)
		} else {
			output.SetStr(safeURLQuery(input.Str()))
		}
		return
	}
	if isSensitiveKey(key) {
		output.SetStr(mask)
		return
	}
	if depth > s.config.MaxDepth || s.remaining <= 0 {
		output.SetStr("[REDACTED:limit]")
		return
	}
	s.remaining--
	if isHTTPRouteKey(key) {
		if input.Type() != pcommon.ValueTypeStr || len(input.Str()) > s.config.MaxStringBytes {
			output.SetStr(unsafeHTTPRoute)
		} else {
			output.SetStr(safeHTTPRoute(input.Str()))
		}
		return
	}
	if isSQLKey(key) {
		if input.Type() != pcommon.ValueTypeStr {
			output.SetStr("[REDACTED:sql]")
		} else {
			output.SetStr(s.sql(input.Str()))
		}
		return
	}
	switch input.Type() {
	case pcommon.ValueTypeEmpty:
	case pcommon.ValueTypeStr:
		raw := input.Str()
		if len(raw) <= s.config.MaxStringBytes && isHTTPURLField(key) {
			raw = redactTypedAuthURL(raw)
		}
		output.SetStr(s.textValue(raw, depth, isExceptionStackTraceKey(key)))
	case pcommon.ValueTypeInt:
		raw := strconv.FormatInt(input.Int(), 10)
		if cleaned := redactText(raw); cleaned != raw {
			output.SetStr(cleaned)
		} else {
			output.SetInt(input.Int())
		}
	case pcommon.ValueTypeDouble:
		// Inspect the complete decimal representation, not scientific notation:
		// an exactly representable CPF stored as Double must not evade matching.
		raw := strconv.FormatFloat(input.Double(), 'f', -1, 64)
		if cleaned := redactText(raw); cleaned != raw {
			output.SetStr(cleaned)
		} else {
			output.SetDouble(input.Double())
		}
	case pcommon.ValueTypeBool:
		output.SetBool(input.Bool())
	case pcommon.ValueTypeBytes:
		output.SetStr("[REDACTED:bytes]")
	case pcommon.ValueTypeMap:
		if input.Map().Len() > s.config.MaxCollectionItems || input.Map().Len() > s.remaining {
			output.SetStr("[REDACTED:limit]")
			return
		}
		s.mapInto(input.Map(), output.SetEmptyMap(), depth)
	case pcommon.ValueTypeSlice:
		if input.Slice().Len() > s.config.MaxCollectionItems || input.Slice().Len() > s.remaining {
			output.SetStr("[REDACTED:limit]")
			return
		}
		values := output.SetEmptySlice()
		for i := 0; i < input.Slice().Len(); i++ {
			s.value(input.Slice().At(i), values.AppendEmpty(), depth+1, "")
		}
	default:
		output.SetStr(mask)
	}
}

func (s *sanitizer) native(input any, depth int, key string) any {
	if diagnosticCountKey(key) {
		if depth > s.config.MaxDepth || s.remaining <= 0 {
			return "[REDACTED:limit]"
		}
		s.remaining--
		if value, ok := input.(json.Number); ok {
			if number, err := value.Int64(); err == nil && number >= 0 {
				return value
			}
		}
		if value, ok := input.(string); ok && isMarker(value) {
			return value
		}
		return mask
	}
	if isURLQueryKey(key) {
		if depth > s.config.MaxDepth || s.remaining <= 0 {
			return "[REDACTED:limit]"
		}
		s.remaining--
		if value, ok := input.(string); ok && len(value) <= s.config.MaxStringBytes {
			return safeURLQuery(value)
		}
		return unsafeURLQuery
	}
	if isSensitiveKey(key) {
		return mask
	}
	if depth > s.config.MaxDepth || s.remaining <= 0 {
		return "[REDACTED:limit]"
	}
	s.remaining--
	if isHTTPRouteKey(key) {
		if value, ok := input.(string); ok && len(value) <= s.config.MaxStringBytes {
			return safeHTTPRoute(value)
		}
		return unsafeHTTPRoute
	}
	if isSQLKey(key) {
		if value, ok := input.(string); ok {
			return s.sql(value)
		}
		return "[REDACTED:sql]"
	}
	switch value := input.(type) {
	case nil, bool:
		return value
	case string:
		if len(value) <= s.config.MaxStringBytes && isHTTPURLField(key) {
			value = redactTypedAuthURL(value)
		}
		return s.textValue(value, depth, isExceptionStackTraceKey(key))
	case json.Number:
		if cleaned := redactText(value.String()); cleaned != value.String() {
			return cleaned
		}
		if strings.ContainsAny(value.String(), "eE") {
			if number, err := strconv.ParseFloat(value.String(), 64); err == nil {
				decimal := strconv.FormatFloat(number, 'f', -1, 64)
				if cleaned := redactText(decimal); cleaned != decimal {
					return cleaned
				}
			}
		}
		return value
	case map[string]any:
		if len(value) > s.config.MaxCollectionItems || len(value) > s.remaining {
			return "[REDACTED:limit]"
		}
		redis := false
		for k, v := range value {
			nk := normalizedKey(k)
			if nk == "rediscommand" || nk == "dbrediscommand" {
				redis = true
			}
			if nk == "dbsystem" || nk == "dbsystemname" {
				if raw, ok := v.(string); ok {
					decoded, valid := decodeTextLayers(raw)
					redis = redis || valid && strings.EqualFold(strings.TrimSpace(decoded), "redis")
				}
			}
		}
		out := make(map[string]any, len(value))
		i := 0
		for k, v := range value {
			cleanKey := s.key(k, i)
			redactedKey := cleanKey != k
			i++
			for {
				if _, duplicate := out[cleanKey]; !duplicate {
					break
				}
				cleanKey = fmt.Sprintf("elven.redacted_key_%d", i)
				i++
			}
			if redactedKey {
				out[cleanKey] = mask
			} else if redis && redisDiagnostic(k) {
				if depth+1 > s.config.MaxDepth || s.remaining <= 0 {
					out[cleanKey] = "[REDACTED:limit]"
				} else {
					s.remaining--
					clean := mask
					if raw, ok := v.(string); ok && len(raw) <= s.config.MaxStringBytes {
						clean = redisDiagnosticValue(k, raw)
					}
					out[cleanKey] = clean
				}
			} else if redis && redisField(k) && !isSensitiveKey(k) {
				if depth+1 > s.config.MaxDepth || s.remaining <= 0 {
					out[cleanKey] = "[REDACTED:limit]"
				} else if raw, ok := v.(string); ok && len(raw) <= s.config.MaxStringBytes {
					s.remaining--
					out[cleanKey] = redisOperation(raw)
				} else {
					out[cleanKey] = "[REDACTED:redis]"
				}
			} else {
				out[cleanKey] = s.native(v, depth+1, k)
			}
		}
		return out
	case []any:
		if len(value) > s.config.MaxCollectionItems || len(value) > s.remaining {
			return "[REDACTED:limit]"
		}
		out := make([]any, len(value))
		for i := range value {
			out[i] = s.native(value[i], depth+1, "")
		}
		return out
	default:
		return mask
	}
}
