// Copyright Elven Observability. Licensed under the Apache License, Version 2.0.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
)

const (
	optIn          = "elven.observability/inject"
	runtimeVersion = "elven.observability/runtime-version"
	runtimeABI     = "elven.observability/runtime-abi"
	maxReviewSize  = 2 * 1024 * 1024
)

var (
	dnsName       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	objUID        = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	imageID       = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9._:/-]{0,509})@sha256:[a-f0-9]{64}$`)
	major         = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)
	runtimeImages = map[string]string{
		"dotnet":   "dotnet-instrumentation-operator",
		"java":     "elven-auto-java",
		"nodejs":   "elven-auto-nodejs",
		"nodejs20": "elven-auto-nodejs20",
		"python":   "elven-auto-python",
	}
)

type plan struct {
	Namespace    string            `json:"namespace"`
	NamespaceUID string            `json:"namespaceUID"`
	OwnerLabel   string            `json:"ownerLabel"`
	Marker       string            `json:"marker"`
	InitName     string            `json:"initName"`
	Targets      map[string]target `json:"targets"`
}

type target struct {
	UID             string            `json:"uid"`
	Container       string            `json:"container"`
	Reference       string            `json:"reference"`
	PinnedImage     string            `json:"pinnedImage"`
	Mode            string            `json:"mode"`
	Runtime         string            `json:"runtime"`
	Version         string            `json:"runtimeVersion"`
	ABI             string            `json:"abi"`
	DeclaredVersion bool              `json:"declaredVersion"`
	DeclaredABI     bool              `json:"declaredAbi"`
	NodeSelector    map[string]string `json:"nodeSelector"`
	EnvFrom         []envReference    `json:"envFrom"`
	Add             additions         `json:"add"`
}

type envReference struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Prefix string `json:"prefix"`
}

type additions struct {
	Init    []json.RawMessage `json:"initContainers"`
	Volumes []json.RawMessage `json:"volumes"`
	Env     []json.RawMessage `json:"env"`
	Mounts  []json.RawMessage `json:"volumeMounts"`
}

type fields struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
	Image     string `json:"image"`
}

func unpack(body json.RawMessage) fields {
	var f fields
	_ = json.Unmarshal(body, &f)
	return f
}

func strictJSON(body []byte, dest any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return err
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func readPlan(body []byte) (plan, error) {
	var p plan
	if len(body) > 768*1024 || strictJSON(body, &p) != nil ||
		!dnsName.MatchString(p.Namespace) || !objUID.MatchString(p.NamespaceUID) ||
		!strings.HasPrefix(p.OwnerLabel, "elven.observability/") || !dnsName.MatchString(strings.TrimPrefix(p.OwnerLabel, "elven.observability/")) ||
		p.Marker != p.OwnerLabel+"-admitted" || !strings.HasPrefix(p.InitName, "elven-") ||
		!dnsName.MatchString(p.InitName) || len(p.InitName) > 63 || len(p.Targets) > 30 {
		return plan{}, errors.New("invalid Elven admission scope")
	}
	for name, t := range p.Targets {
		parts := imageID.FindStringSubmatch(t.PinnedImage)
		image, runtimeOK := runtimeImages[t.Runtime]
		if !dnsName.MatchString(name) || !objUID.MatchString(t.UID) || !dnsName.MatchString(t.Container) ||
			(t.Mode != "gerenciado" && t.Mode != "profiler") ||
			!runtimeOK ||
			!slices.Contains([]string{"musl-amd64", "glibc-amd64", "musl-arm64", "glibc-arm64"}, t.ABI) ||
			!major.MatchString(t.Version) || (t.Mode == "profiler" && t.Runtime != "dotnet") ||
			len(parts) != 2 || (t.Reference != t.PinnedImage && t.Reference != parts[1]) ||
			len(t.NodeSelector) > 20 || len(t.EnvFrom) > 12 || len(t.Add.Init) != 1 ||
			unpack(t.Add.Init[0]).Name != p.InitName ||
			!strings.HasPrefix(unpack(t.Add.Init[0]).Image, "docker.io/elvenobservability/"+image+":") ||
			!imageID.MatchString(unpack(t.Add.Init[0]).Image) || len(t.Add.Volumes) != 2 || len(t.Add.Mounts) != 2 ||
			len(t.Add.Env) < 8 || len(t.Add.Env) > 80 {
			return plan{}, errors.New("invalid Elven admission target")
		}
		for _, array := range [][]json.RawMessage{t.Add.Volumes, t.Add.Mounts, t.Add.Env} {
			seen := map[string]bool{}
			for _, raw := range array {
				f := unpack(raw)
				if f.Name == "" || seen[f.Name] || len(f.Name) > 128 {
					return plan{}, errors.New("invalid Elven admission additions")
				}
				seen[f.Name] = true
			}
		}
	}
	return p, nil
}
