package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testCertificate makes a self-signed certificate for 127.0.0.1.
func testCertificate(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return key, certificate
}

// testCertificatePEM is a new key and certificate as the supervisor writes them.
func testCertificatePEM(t *testing.T) []byte {
	t.Helper()
	key, certificate := testCertificate(t)
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
}

func writeTestCertificate(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), certificateFileName)
	if err := os.WriteFile(path, testCertificatePEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// The whole service: wait for Plex, verify it, serve over TLS, shut down on cancellation.
func TestServeProxyLifecycle(t *testing.T) {
	var probeStatus atomic.Int64
	probeStatus.Store(http.StatusServiceUnavailable) // Plex is still starting
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get(tokenName) != "":
			io.WriteString(w, "library")
		case r.URL.Path == "/library/sections":
			w.WriteHeader(int(probeStatus.Load()))
		case r.URL.Path == "/identity":
			fmt.Fprintf(w, `{"MediaContainer":{"size":0,"machineIdentifier":"%s","claimed":true,"version":"1.2.3"}}`, strings.Repeat("a", 40))
		default:
			t.Errorf("tokenless request reached Plex: %s", r.URL.Path)
		}
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	tokenPath := filepath.Join(t.TempDir(), "tokens.txt")
	if err := writeTokenHashes(tokenPath, tokenSet{sha256.Sum256([]byte("owner-secret")): {class: classOwner}}, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	options := proxyOptions{listen: freeAddress(t), upstream: target, tokenFile: tokenPath, headerTimeout: time.Second}
	options.certificate = writeTestCertificate(t)
	var logs syncBuffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- serveProxy(ctx, options, newAccessLogger(&logs), testLogger(&logs)) }()

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	get := func(path, token string) (int, string) {
		t.Helper()
		request, _ := http.NewRequest("GET", "https://"+options.listen+path, nil)
		if token != "" {
			request.Header.Set(tokenName, token)
		}
		response, err := client.Do(request)
		if err != nil {
			return 0, err.Error()
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(body)
	}
	time.Sleep(100 * time.Millisecond)
	if status, _ := get("/identity", ""); status != 0 {
		t.Fatal("proxy listened before Plex was verified")
	}
	probeStatus.Store(http.StatusUnauthorized)
	deadline := time.Now().Add(15 * time.Second)
	for {
		if status, body := get("/identity", ""); status == 200 && strings.Contains(body, `version="1.2.3"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy never started: %s", logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if status, body := get("/library/sections", "owner-secret"); status != 200 || body != "library" {
		t.Fatalf("authorized request = %d %q", status, body)
	}
	if status, _ := get("/library/sections", ""); status != 403 {
		t.Fatalf("tokenless request = %d", status)
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("clean shutdown returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("proxy did not shut down")
	}
	for _, want := range []string{`msg="waiting for Plex"`, "msg=listening mode=enforcing", `msg="shut down"`,
		"method=GET path=/identity status=200 result=answered token=none",
		"method=GET path=/library/sections status=200 result=forwarded token=owner token_ref=",
		"method=GET path=/library/sections status=403 result=rejected reason=no_token token=none"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing %s in logs: %s", want, logs.String())
		}
	}
	if strings.Contains(logs.String(), "owner-secret") {
		t.Error("logs expose a token")
	}
}

func TestServeProxyRefusesAnOpenPlex(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	tokenPath := filepath.Join(t.TempDir(), "tokens.txt")
	if err := writeTokenHashes(tokenPath, tokenSet{sha256.Sum256([]byte("owner-secret")): {class: classOwner}}, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	options := proxyOptions{listen: freeAddress(t), upstream: target, tokenFile: tokenPath, headerTimeout: time.Second}
	for _, logOnly := range []bool{false, true} {
		options.logOnly = logOnly
		err := serveProxy(t.Context(), options, slog.New(slog.DiscardHandler), slog.New(slog.DiscardHandler))
		if !errors.Is(err, errUpstreamOpen) {
			t.Fatalf("logOnly=%t: expected open Plex error, got %v", logOnly, err)
		}
		if connection, err := net.DialTimeout("tcp", options.listen, time.Second); err == nil {
			connection.Close()
			t.Fatal("listened despite an open Plex")
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	for _, test := range []struct {
		args   []string
		worker bool
		want   int
	}{
		{args: []string{"-h"}, want: 0},
		{args: []string{"-no-such-flag"}, want: 2},
		{args: []string{"proxy"}, want: 2},
		{args: []string{"-upstream", "ftp://example"}, want: 1},
		{args: []string{"-user", "no-such-user-plexproxy-test"}, want: 1},
		{args: []string{"-run-dir", filepath.Join(t.TempDir(), "missing")}, worker: true, want: 1},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			if test.worker {
				t.Setenv(workerVariable, "1")
			}
			var output bytes.Buffer
			if got := run(t.Context(), test.args, &output, &output); got != test.want {
				t.Errorf("run(%q) = %d, want %d: %s", test.args, got, test.want, &output)
			}
		})
	}
}
