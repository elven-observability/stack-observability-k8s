# Elven Privacy Processor

A bounded OTLP sanitization policy. It transforms the telemetry copy **before**
persistent queues and exporters; it does not rewrite the application's stdout,
files or in-process logging objects.

    elven_privacy:
      log_body_mode: selective
      preserve_span_links: true
      max_depth: 24
      max_string_bytes: 262144
      max_collection_items: 4096

Selective mode preserves useful text/JSON and redacts recognized credential and
PII values, not the entire log. Strict mode replaces all log bodies and still
applies the same envelope policy. Both modes sanitize resource, scope, log, span,
event, link, metric metadata and exemplar attribute values, including nested
maps, arrays and sensitive field names. Trace/span/link IDs, timestamps, status
codes and numeric metric observations retain their meaning. Opaque vendor
tracestate is removed, not mistaken for required trace identity.

Known sensitive fields are masked regardless of the value's scalar/container
type. Strings are inspected for common credentials, email, Brazilian documents,
payment-card patterns and labelled identifiers. Encoding layers are bounded.
JSON is parsed and reserialized recursively rather than editing escaped fragments
with regex. Bytes, malformed JSON-looking content and exceeded budgets produce
explicit redaction markers; they never fall back to the raw payload.
For container stdout/stderr from `/var/log/pods/`, a three-digit HTTP status
prefix such as `[200] request completed` is kept and the message is sanitized
as text. The second pass also recognizes an exact, standalone `[REDACTED]`
token before ordinary prose and still sanitizes the whole message. Attached
markers, JSON-like suffixes, malformed structured data, and unattributed
OTLP bodies use the previous policy.

In free-form key/value logs, commas, semicolons and ampersands may be part of
a credential and are not trusted as value boundaries. Quoted/compound sensitive
values are consumed completely; malformed values mask the ambiguous remainder.
Unquoted raw Cookie/Authorization headers can contain internal key/value pairs,
so their whole remainder is treated as sensitive. Prefer structured logs or
properly quoted values to retain operational fields following such headers.

The configurable depth ceiling is 24. Nested AnyValue maps/slices consume more
than one protobuf message level each, in addition to the OTLP envelope; allowing
32 caused a real downstream decoder recursion-limit rejection. The lower bound
leaves interoperability headroom rather than increasing the receiver's recursion
limit to make a test pass. Deeper subtrees are masked before queueing/export.

SQL statement fields and recognized SQL within text retain a diagnostic query
shape while strings, numeric values, binds and comments are removed. This is a
conservative lexer, **not a universal database parser** or SQL execution engine.
Unsupported/malformed lexical forms are masked as a whole. Dialects and unquoted
identifiers still require review; do not use the output as executable SQL or
promise capture of every statement.

The HTTP route policy preserves supported, bounded route templates as emitted
by the framework, including optional parameters; it does not derive a route
from raw `url.path`. Default values, opaque URL fragments and unsupported
constraints are not exported. Query strings use a small allowlist of typed
pagination/sort values and known parameter names; private values are replaced
and unknown keys are omitted. The same projection applies to URLs embedded
in text. Typed HTTP URL/path fields and embedded absolute URLs also mask an
opaque path suffix after explicit password reset, verification and other
named recovery routes. Known static action paths and framework route
templates remain available; ordinary product/catalog IDs are unchanged by
this rule. HTTP/Kafka payloads, Kafka keys/headers, and raw request metadata are
not part of that projection. Common operation/topic/partition fields remain
separate from the payload, and exact nonnegative typed size/offset attributes
remain integers, including large Kafka offsets.

Redis spans that identify `db.system` or `db.system.name` as `redis` use a
different path: keep only an allowlisted command name, never SQL-parse Redis
operands. Span names and statement/operation/summary attributes lose keys,
values, Lua scripts and subcommand arguments. Known Redis key/argument/value
attributes are masked even without that context. In a known Redis span,
status text and exception message/stacktrace may echo arbitrary operands and
are masked; exception type, ERROR status, trace/span IDs and database index
remain useful. Nested structured Redis log fields follow the same rule.
Unknown command forms/RESP become `[REDACTED:redis]`. This requires a newly
built and promoted Collector; already-published v1.0.1 images do not acquire
the change by updating chart values. It is not a guarantee about unlabelled
operands in arbitrary log text or fields unknown to this policy.

Selective non-Redis exception handling keeps operational messages and useful
Java/Node/Python stack frames while masking recognized sensitive substrings in
`exception.message`, `exception.stacktrace`, both the span status message and
`status.description` attributes, and correlated error logs. The Go suite tests
actual pdata handlers followed by OTLP protobuf serialization and decoding.
These tests are evidence for the processor's data boundary, not proof that a
particular SDK exports the fields or that a compiled Collector/queue/backend
has executed this source. In typed non-Redis exception stack fields, a
conventional .NET method frame also ends a preceding bare credential field.
The credential is masked without consuming the method and line number; generic
logs and malformed quoted or compound values retain fail-closed behavior.
In explicitly identified Redis contexts, exception
messages/status descriptions retain only an exact leading ASCII error category
from a finite Redis protocol allowlist, as e.g. `[REDACTED:redis:WRONGTYPE]`.
Unknown categories, non-string values, encoded prefixes and malformed inputs
remain fully masked. No following key/value/script/address/message is retained.
Redis stack traces remain fully masked even if they start with a known code:
arbitrary Redis keys/scripts can resemble paths or frame names, so a frame-pattern
allowlist cannot prove those values safe. Only an exact generated finite marker
is idempotent; private suffixes appended to markers fail closed. Configured
size/depth/primitive limits still apply. This source change requires a rebuilt,
tested and signed/promoted Collector; old published images are unchanged.

This is **not universal PII detection or anonymization**. Free-form personal names,
novel field names, secrets without recognizable syntax, application-specific
payloads, compressed/encrypted objects and numeric metric values cannot be
classified reliably by this policy. Avoid producing sensitive telemetry at the
source, keep payload/parameter collection disabled, review the policy with
synthetic fixtures, and use strict mode or disable a signal if required.
Profiles are a separate data path and are not sanitized by this processor.

Run Go unit/race tests in this module. The distribution additionally executes
the actual compiled Collector against OTLP inputs, HTTPS sinks and persistent
queue inspection; unit tests alone do not establish runtime wiring or tenant
acceptance.
