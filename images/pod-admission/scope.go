// Copyright Elven Observability. Licensed under the Apache License, Version 2.0.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const saPath = "/var/run/secrets/kubernetes.io/serviceaccount/"

type apiScope struct {
	namespace string
	endpoint  string
	tokenPath string
	client    *http.Client
}

func inCluster(namespace string) (*apiScope, error) {
	ip := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if port == "" {
		port = os.Getenv("KUBERNETES_SERVICE_PORT")
	}
	n, err := strconv.Atoi(port)
	addr, ipErr := netip.ParseAddr(ip)
	if err != nil || ipErr != nil || !addr.IsValid() || addr.IsLoopback() ||
		addr.IsUnspecified() || addr.IsMulticast() || n < 1 || n > 65535 {
		return nil, errors.New("invalid in-cluster Kubernetes service identity")
	}
	b, err := os.ReadFile(saPath + "ca.crt")
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("missing Kubernetes service CA")
	}
	return &apiScope{namespace, "https://" + net.JoinHostPort(ip, port), saPath + "token", &http.Client{
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: time.Second, KeepAlive: 20 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
			TLSHandshakeTimeout: time.Second, ResponseHeaderTimeout: time.Second,
			MaxIdleConnsPerHost: 8, MaxConnsPerHost: 16, IdleConnTimeout: 30 * time.Second,
		},
		Timeout:       1400 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (a *apiScope) get(ctx context.Context, path string) (metadata, bool) {
	data, err := os.ReadFile(a.tokenPath)
	token := strings.TrimSpace(string(data))
	if err != nil || len(token) < 32 || len(token) > 16384 || strings.ContainsAny(token, "\r\n\t ") {
		return metadata{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.endpoint+path, nil)
	if err != nil {
		return metadata{}, false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return metadata{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return metadata{}, false
	}
	var resource struct{ Metadata metadata }
	if json.NewDecoder(io.LimitReader(resp.Body, maxReviewSize)).Decode(&resource) != nil {
		return metadata{}, false
	}
	return resource.Metadata, true
}

func (a *apiScope) Owns(ctx context.Context, namespaceUID string, rs owner, deployment, deploymentUID string) bool {
	if !dnsName.MatchString(rs.Name) || !dnsName.MatchString(deployment) {
		return false
	}
	// Two reads, both bounded. Cache neither UID across requests, so re-created
	// namespaces or ReplicaSets cannot inherit permission from a stale object.
	ns, ok := a.get(ctx, "/api/v1/namespaces/"+a.namespace)
	if !ok || ns.Name != a.namespace || ns.UID != namespaceUID {
		return false
	}
	m, ok := a.get(ctx, "/apis/apps/v1/namespaces/"+a.namespace+"/replicasets/"+rs.Name)
	if !ok || m.Name != rs.Name || m.Namespace != a.namespace || m.UID != rs.UID {
		return false
	}
	for _, d := range m.OwnerReferences {
		if d.Controller && d.Kind == "Deployment" && d.APIVersion == "apps/v1" &&
			d.Name == deployment && d.UID == deploymentUID {
			return true
		}
	}
	return false
}
