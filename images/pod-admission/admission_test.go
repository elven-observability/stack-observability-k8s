package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const namespace = "synthetic-hlg"
const fixtureDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type testScope struct{ reads int }

func (s *testScope) Owns(_ context.Context, ns string, rs owner, dep, uid string) bool {
	s.reads++
	return ns == "namespace-uid" && rs.UID == "replicaset-uid" && dep == "checkout" && uid == "deployment-uid"
}

func entries(s ...string) []json.RawMessage {
	ret := make([]json.RawMessage, 0, len(s))
	for _, v := range s {
		ret = append(ret, json.RawMessage(v))
	}
	return ret
}

func synthetic(t *testing.T) (handler, admissionRequest, map[string]any) {
	t.Helper()
	plan := plan{namespace, "namespace-uid", "elven.observability/example", "elven.observability/example-admitted", "elven-fixture", map[string]target{
		"checkout": {UID: "deployment-uid", Container: "app", Reference: "registry.example/checkout:hlg",
			PinnedImage: "registry.example/checkout:hlg@sha256:" + fixtureDigest, Mode: "gerenciado", Runtime: "dotnet", Version: "10", ABI: "musl-amd64",
			NodeSelector: map[string]string{"pool": "apps"}, Add: additions{
				Init:    entries(`{"name":"elven-fixture","image":"docker.io/elvenobservability/dotnet-instrumentation-operator:v0.0.0@sha256:` + fixtureDigest + `"}`),
				Volumes: entries(`{"name":"elven-sdk","emptyDir":{}}`, `{"name":"elven-tls","secret":{}}`),
				Mounts:  entries(`{"name":"elven-sdk","mountPath":"/elven/sdk"}`, `{"name":"elven-tls","mountPath":"/elven/tls"}`),
				Env: entries(`{"name":"DOTNET_STARTUP_HOOKS"}`, `{"name":"OTEL_DOTNET_AUTO_HOME"}`, `{"name":"OTEL_SERVICE_NAME"}`,
					`{"name":"ELVEN_SERVICE_NAMESPACE"}`, `{"name":"ELVEN_ENVIRONMENT"}`, `{"name":"OTEL_TRACES_EXPORTER"}`,
					`{"name":"OTEL_METRICS_EXPORTER"}`, `{"name":"OTEL_LOGS_EXPORTER"}`),
			}},
	}}
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	config, err := readPlan(b)
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"metadata":{"namespace":"synthetic-hlg","name":"checkout-111-example","generateName":"checkout-111-","labels":{
	"pod-template-hash":"111"},"ownerReferences":[{"controller":true,"kind":"ReplicaSet","apiVersion":"apps/v1",
	"name":"checkout-111","uid":"replicaset-uid"}],"annotations":{"elven.observability/inject":"dotnet"}},
	"spec":{"nodeSelector":{"pool":"apps"},"containers":[{"name":"app","image":"registry.example/checkout:hlg",
	"env":[{"name":"CORECLR_PROFILER","value":"preserve-foreign-agent"}]}]}}`
	var object map[string]any
	if err = json.Unmarshal([]byte(raw), &object); err != nil {
		t.Fatal(err)
	}
	r := admissionRequest{UID: "review-uid", Namespace: namespace, Operation: "CREATE", Object: json.RawMessage(raw)}
	r.Resource.Resource, r.Resource.Version = "pods", "v1"
	r.UserInfo.Username = "system:serviceaccount:kube-system:replicaset-controller"
	return handler{config, &testScope{}}, r, object
}

func TestMutationOnlyAppendsAndPinsTheReviewedTag(t *testing.T) {
	h, r, _ := synthetic(t)
	ops, err := h.mutation(context.Background(), &r)
	if err != nil || len(ops) == 0 || h.scope.(*testScope).reads != 1 {
		t.Fatalf("positive Pod did not receive a patch: %v", err)
	}
	if ops[0] != (patchOp{"test", "/spec/containers/0/image", "registry.example/checkout:hlg"}) ||
		ops[1] != (patchOp{"replace", "/spec/containers/0/image", "registry.example/checkout:hlg@sha256:" + fixtureDigest}) {
		t.Fatalf("did not test and fix exact image")
	}
	if !slices.ContainsFunc(ops, func(op patchOp) bool { return op.Path == "/spec/containers/0/env/-" }) {
		t.Fatal("the pre-existing environment was not preserved")
	}
	for _, op := range ops[2:] {
		if op.Op != "add" {
			t.Fatal("the patch replaced a foreign property")
		}
	}
}

func TestOutOfScopeAndConflictingPodsAreNotMutated(t *testing.T) {
	for _, check := range []string{"wrong-namespace", "user-created", "without-opt-in", "different-digest",
		"foreign-agent", "wrong-node", "forged-owner", "already-injected", "profiler-conflict", "wrong-subresource",
		"different-runtime", "different-version", "different-abi"} {
		t.Run(check, func(t *testing.T) {
			h, r, p := synthetic(t)
			meta, spec := p["metadata"].(map[string]any), p["spec"].(map[string]any)
			app := spec["containers"].([]any)[0].(map[string]any)
			switch check {
			case "wrong-namespace":
				r.Namespace = "synthetic-prd"
			case "user-created":
				r.UserInfo.Username = "non-controller"
			case "without-opt-in":
				delete(meta["annotations"].(map[string]any), optIn)
			case "different-digest":
				app["image"] = "registry.example/checkout:other"
			case "different-runtime":
				meta["annotations"].(map[string]any)[optIn] = "nodejs"
			case "different-version":
				meta["annotations"].(map[string]any)[runtimeVersion] = "11"
			case "different-abi":
				meta["annotations"].(map[string]any)[runtimeABI] = "glibc-amd64"
			case "foreign-agent":
				meta["annotations"].(map[string]any)["instrumentation.opentelemetry.io/inject-dotnet"] = "true"
			case "wrong-node":
				spec["nodeSelector"].(map[string]any)["pool"] = "other"
			case "forged-owner":
				meta["ownerReferences"].([]any)[0].(map[string]any)["uid"] = "different-rs"
			case "already-injected":
				meta["labels"].(map[string]any)[h.config.OwnerLabel] = "sdk"
			case "profiler-conflict":
				target := h.config.Targets["checkout"]
				target.Mode = "profiler"
				h.config.Targets["checkout"] = target
			case "wrong-subresource":
				r.SubResource = "ephemeralcontainers"
			}
			r.Object, _ = json.Marshal(p)
			ops, _ := h.mutation(context.Background(), &r)
			if len(ops) != 0 {
				t.Fatal("unexpected patch")
			}
		})
	}
}

func TestAdmissionReviewUIDAndNoLeak(t *testing.T) {
	h, r, _ := synthetic(t)
	body, _ := json.Marshal(admissionReview{Version: "admission.k8s.io/v1", Kind: "AdmissionReview", Request: &r})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(body)))
	var reply admissionReview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Response.UID != r.UID ||
		!reply.Response.Allowed || reply.Response.PatchType != "JSONPatch" || len(reply.Response.Patch) == 0 {
		t.Fatal("invalid AdmissionReview round trip")
	}
	if strings.Contains(string(reply.Response.Patch), "preserve-foreign-agent") {
		t.Fatal("a user-supplied environment value was copied into the response patch")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/mutate", strings.NewReader(strings.Repeat("x", maxReviewSize+1))))
	if w.Code != http.StatusBadRequest {
		t.Fatal("invalid review reached mutation")
	}
}
