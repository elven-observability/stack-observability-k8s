// Copyright Elven Observability. Licensed under the Apache License, Version 2.0.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

type owner struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller"`
}

type metadata struct {
	Name            string            `json:"name"`
	GenerateName    string            `json:"generateName"`
	Namespace       string            `json:"namespace"`
	UID             string            `json:"uid"`
	Annotations     map[string]string `json:"annotations"`
	Labels          map[string]string `json:"labels"`
	OwnerReferences []owner           `json:"ownerReferences"`
}

type podContainer struct {
	Name         string            `json:"name"`
	Image        string            `json:"image"`
	Env          []json.RawMessage `json:"env"`
	VolumeMounts []json.RawMessage `json:"volumeMounts"`
	EnvFrom      []struct {
		ConfigMap *struct{ Name string } `json:"configMapRef"`
		Secret    *struct{ Name string } `json:"secretRef"`
		Prefix    string                 `json:"prefix"`
	} `json:"envFrom"`
}

type pod struct {
	Metadata metadata `json:"metadata"`
	Spec     struct {
		NodeSelector   map[string]string     `json:"nodeSelector"`
		NodeName       string                `json:"nodeName"`
		HostPID        bool                  `json:"hostPID"`
		HostIPC        bool                  `json:"hostIPC"`
		HostNetwork    bool                  `json:"hostNetwork"`
		OS             struct{ Name string } `json:"os"`
		Volumes        []json.RawMessage     `json:"volumes"`
		InitContainers []json.RawMessage     `json:"initContainers"`
		Containers     []podContainer        `json:"containers"`
	} `json:"spec"`
}

type admissionRequest struct {
	UID         string `json:"uid"`
	Namespace   string `json:"namespace"`
	Operation   string `json:"operation"`
	SubResource string `json:"subResource"`
	DryRun      bool   `json:"dryRun"`
	Resource    struct {
		Group    string `json:"group"`
		Version  string `json:"version"`
		Resource string `json:"resource"`
	} `json:"resource"`
	UserInfo struct{ Username string } `json:"userInfo"`
	Object   json.RawMessage           `json:"object"`
}

type admissionReview struct {
	Version  string             `json:"apiVersion"`
	Kind     string             `json:"kind"`
	Request  *admissionRequest  `json:"request,omitempty"`
	Response *admissionResponse `json:"response,omitempty"`
}

type admissionResponse struct {
	UID       string   `json:"uid"`
	Allowed   bool     `json:"allowed"`
	Patch     []byte   `json:"patch,omitempty"`
	PatchType string   `json:"patchType,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

type scopeReader interface {
	Owns(ctx context.Context, namespaceUID string, rs owner, deployment, deploymentUID string) bool
}

type handler struct {
	config plan
	scope  scopeReader
}

func controller(name string) bool {
	return name == "system:kube-controller-manager" || name == "system:serviceaccount:kube-system:replicaset-controller"
}

func selectedOwner(pod pod) (owner, string, bool) {
	hash := pod.Metadata.Labels["pod-template-hash"]
	if hash == "" || !dnsName.MatchString(hash) || strings.Contains(hash, ".") {
		return owner{}, "", false
	}
	var rs owner
	for _, item := range pod.Metadata.OwnerReferences {
		if !item.Controller {
			continue
		}
		if rs.Name != "" || item.Kind != "ReplicaSet" || item.APIVersion != "apps/v1" ||
			!objUID.MatchString(item.UID) || !strings.HasSuffix(item.Name, "-"+hash) ||
			pod.Metadata.GenerateName != item.Name+"-" ||
			(pod.Metadata.Name != "" && !strings.HasPrefix(pod.Metadata.Name, pod.Metadata.GenerateName)) {
			return owner{}, "", false
		}
		rs = item
	}
	return rs, strings.TrimSuffix(rs.Name, "-"+hash), rs.Name != ""
}

func configRefs(app podContainer) ([]envReference, bool) {
	refs := make([]envReference, 0, len(app.EnvFrom))
	for _, value := range app.EnvFrom {
		switch {
		case value.ConfigMap != nil && value.Secret == nil:
			refs = append(refs, envReference{"configMapRef", value.ConfigMap.Name, value.Prefix})
		case value.Secret != nil && value.ConfigMap == nil:
			refs = append(refs, envReference{"secretRef", value.Secret.Name, value.Prefix})
		default:
			return nil, false
		}
	}
	return refs, true
}

func conflict(current, incoming []json.RawMessage, predicate func(fields, fields) bool) bool {
	for _, a := range current {
		actual := unpack(a)
		for _, b := range incoming {
			next := unpack(b)
			if actual.Name == next.Name || (predicate != nil && predicate(actual, next)) {
				return true
			}
		}
	}
	return false
}

func pathsOverlap(a, b fields) bool {
	return a.MountPath != "" && (a.MountPath == b.MountPath ||
		strings.HasPrefix(a.MountPath, strings.TrimRight(b.MountPath, "/")+"/") ||
		strings.HasPrefix(b.MountPath, strings.TrimRight(a.MountPath, "/")+"/"))
}

func otherAgent(p pod, app podContainer, mode string) bool {
	for name, value := range p.Metadata.Annotations {
		if strings.HasPrefix(name, "instrumentation.opentelemetry.io/inject-") && value != "" && value != "false" {
			return true
		}
	}
	for _, item := range app.Env {
		name := strings.ToUpper(unpack(item).Name)
		if strings.HasPrefix(name, "OTEL_") || strings.HasPrefix(name, "ELVEN_") ||
			name == "DOTNET_BUNDLE_EXTRACT_BASE_DIR" || name == "ASPNETCORE_HOSTINGSTARTUPASSEMBLIES" {
			return true
		}
		if mode == "profiler" && (strings.Contains(name, "PROFIL") || name == "LD_PRELOAD" || name == "LD_AUDIT") {
			return true
		}
	}
	if mode == "profiler" {
		seen := func(value string) bool {
			v := strings.ToLower(value)
			for _, other := range []string{"dynatrace", "oneagent", "datadog", "newrelic", "new_relic", "elastic_apm"} {
				if strings.Contains(v, other) {
					return true
				}
			}
			return false
		}
		for k := range p.Metadata.Annotations {
			if seen(k) {
				return true
			}
		}
		for _, list := range [][]json.RawMessage{p.Spec.InitContainers, p.Spec.Volumes, app.VolumeMounts} {
			for _, entry := range list {
				if seen(unpack(entry).Name) {
					return true
				}
			}
		}
		for _, container := range p.Spec.Containers {
			if container.Name != app.Name && (seen(container.Name) || seen(container.Image)) {
				return true
			}
		}
	}
	return false
}

func escape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func appendPatch(path string, current, added []json.RawMessage, ops []patchOp) []patchOp {
	if current == nil {
		return append(ops, patchOp{"add", path, added})
	}
	for _, item := range added {
		ops = append(ops, patchOp{"add", path + "/-", item})
	}
	return ops
}

func (h handler) mutation(ctx context.Context, r *admissionRequest) ([]patchOp, error) {
	if r.Operation != "CREATE" || r.Namespace != h.config.Namespace || r.SubResource != "" ||
		r.Resource.Group != "" || r.Resource.Version != "v1" || r.Resource.Resource != "pods" ||
		(!r.DryRun && !controller(r.UserInfo.Username)) {
		return nil, nil
	}
	var p pod
	if json.Unmarshal(r.Object, &p) != nil || p.Metadata.Namespace != h.config.Namespace ||
		p.Metadata.Annotations[optIn] == "" || p.Spec.HostPID || p.Spec.HostIPC || p.Spec.HostNetwork ||
		p.Spec.NodeName != "" || !slices.Contains([]string{"", "linux"}, p.Spec.OS.Name) {
		return nil, nil
	}
	rs, deployment, related := selectedOwner(p)
	t, found := h.config.Targets[deployment]
	if !related || !found || p.Metadata.Annotations[optIn] != t.Runtime {
		return nil, nil
	}
	if version := p.Metadata.Annotations[runtimeVersion]; (t.DeclaredVersion || version != "") && version != t.Version {
		return nil, errors.New("runtime-version-changed")
	}
	if abi := p.Metadata.Annotations[runtimeABI]; (t.DeclaredABI || abi != "") && abi != t.ABI {
		return nil, errors.New("runtime-abi-changed")
	}
	if _, already := p.Metadata.Labels[h.config.OwnerLabel]; already {
		return nil, nil
	}
	if _, exists := p.Metadata.Annotations[h.config.Marker]; exists {
		return nil, nil
	}
	for k, value := range t.NodeSelector {
		if p.Spec.NodeSelector[k] != value {
			return nil, errors.New("pod-placement-changed")
		}
	}
	if arch := p.Spec.NodeSelector["kubernetes.io/arch"]; arch != "" && !strings.HasSuffix(t.ABI, "-"+arch) {
		return nil, errors.New("unsupported-architecture")
	}
	for index, app := range p.Spec.Containers {
		if app.Name != t.Container {
			continue
		}
		refs, valid := configRefs(app)
		if app.Image != t.Reference || !valid || !slices.Equal(refs, t.EnvFrom) || otherAgent(p, app, t.Mode) ||
			conflict(p.Spec.InitContainers, t.Add.Init, nil) || conflict(p.Spec.Volumes, t.Add.Volumes, nil) ||
			conflict(app.Env, t.Add.Env, nil) || conflict(app.VolumeMounts, t.Add.Mounts, pathsOverlap) {
			return nil, errors.New("changed-image-or-conflict")
		}
		if !h.scope.Owns(ctx, h.config.NamespaceUID, rs, deployment, t.UID) {
			return nil, errors.New("ownership-not-verified")
		}
		containerPath := "/spec/containers/" + strconv.Itoa(index)
		ops := []patchOp{{"test", containerPath + "/image", t.Reference}}
		if t.Reference != t.PinnedImage {
			ops = append(ops, patchOp{"replace", containerPath + "/image", t.PinnedImage})
		}
		ops = appendPatch("/spec/volumes", p.Spec.Volumes, t.Add.Volumes, ops)
		ops = appendPatch("/spec/initContainers", p.Spec.InitContainers, t.Add.Init, ops)
		ops = appendPatch(containerPath+"/env", app.Env, t.Add.Env, ops)
		ops = appendPatch(containerPath+"/volumeMounts", app.VolumeMounts, t.Add.Mounts, ops)
		// Both maps exist: hash/opt-in were required before selection.
		return append(ops, patchOp{"add", "/metadata/labels/" + escape(h.config.OwnerLabel), "sdk"},
			patchOp{"add", "/metadata/annotations/" + escape(h.config.Marker), deployment}), nil
	}
	return nil, errors.New("reviewed-container-absent")
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")
	var review admissionReview
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReviewSize))
	if d.Decode(&review) != nil || review.Version != "admission.k8s.io/v1" ||
		review.Kind != "AdmissionReview" || review.Request == nil || !objUID.MatchString(review.Request.UID) {
		http.Error(w, "Invalid Kubernetes AdmissionReview", http.StatusBadRequest)
		return
	}
	reply := admissionResponse{UID: review.Request.UID, Allowed: true}
	ops, err := h.mutation(r.Context(), review.Request)
	if err != nil {
		// Fixed reasons only. No names, payloads or headers are logged.
		reply.Warnings = []string{"Elven .NET injection skipped: " + err.Error()}
	} else if len(ops) != 0 {
		reply.Patch, _ = json.Marshal(ops)
		reply.PatchType = "JSONPatch"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(admissionReview{Version: review.Version, Kind: review.Kind, Response: &reply})
}
