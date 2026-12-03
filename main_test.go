package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoggedPath(t *testing.T) {
	for _, test := range []struct{ path, want string }{
		{"/", "/"},
		{"/library/metadata/123/children", "/library/metadata/123/children"},
		{"/video/:/transcode/universal/start.m3u8", "/video/:/transcode/universal/start.m3u8"},
		{"/video/:/transcode/universal/session/abc123/base/index.m3u8", "/video/:/transcode/universal/session/abc123/base/index.m3u8"},
		{"/" + strings.Repeat("a", 300), "/" + strings.Repeat("a", 255) + "…"},
		{"/" + strings.Repeat("a", 254) + "é", "/" + strings.Repeat("a", 254) + "…"},
	} {
		if got := loggedPath(test.path); got != test.want {
			t.Errorf("loggedPath(%.60q) = %q, want %q", test.path, got, test.want)
		}
	}
}

func testProxy(t *testing.T, upstream string, timeout time.Duration) (*httptest.Server, *bytes.Buffer, <-chan struct{}) {
	t.Helper()
	target, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	done := make(chan struct{})
	proxy := withAccessLog(newProxy(target, timeout, testLogger(&logs)), func() tokenSet { return nil }, newAccessLogger(&logs))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &logs, done
}

func TestInterruptedStreamLogged(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(bytes.Repeat([]byte("x"), 8192))
		w.(http.Flusher).Flush()
		// Return before sending the promised content length.
	}))
	defer upstream.Close()
	proxy, logs, done := testProxy(t, upstream.URL, time.Second)
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(proxy.URL + "/private-path?X-Plex-Token=secret-token")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, err = io.ReadAll(response.Body)
	if err == nil {
		t.Fatal("expected an interrupted response body")
	}
	<-done
	if response.StatusCode != http.StatusPartialContent {
		t.Fatalf("status = %d", response.StatusCode)
	}
	for _, want := range []string{"path=/private-path status=206 result=forwarded token=unknown", "error=plex_interrupted"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing %q in logs: %s", want, logs)
		}
	}
	for _, secret := range []string{"X-Plex-Token", "secret-token"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logs expose %q", secret)
		}
	}
}

func TestUpstreamHeaderTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // Accept the request but never send response headers.
	}))
	defer upstream.Close()
	proxy, logs, done := testProxy(t, upstream.URL, 50*time.Millisecond)
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(proxy.URL + "/?X-Plex-Token=secret-token")
	if err != nil {
		t.Fatal(err) // Must get a proxy response, not reach the client's timeout.
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	<-done
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", response.StatusCode)
	}
	if !strings.Contains(logs.String(), `msg="Plex did not answer" id=1 reason=timeout method=GET path=/`) || !strings.Contains(logs.String(), "status=502 result=forwarded") || !strings.Contains(logs.String(), "error=plex_timeout") {
		t.Fatalf("unexpected logs: %s", logs)
	}
}

func TestHeaderTimeoutDoesNotLimitStreaming(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "10")
		w.Write([]byte("first"))
		w.(http.Flusher).Flush()
		time.Sleep(150 * time.Millisecond)
		w.Write([]byte("last!"))
	}))
	defer upstream.Close()
	proxy, logs, done := testProxy(t, upstream.URL, 50*time.Millisecond)
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if string(body) != "firstlast!" || response.StatusCode != http.StatusOK {
		t.Fatalf("response = %d %q", response.StatusCode, body)
	}
	if !strings.Contains(logs.String(), "status=200 result=forwarded token=none ms=") || !strings.Contains(logs.String(), "bytes=10\n") || !strings.Contains(logs.String(), "plex_ms=") || strings.Contains(logs.String(), "error=") {
		t.Fatalf("unexpected logs: %s", logs)
	}
}

func testLogger(output io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(output, nil))
}

// syncBuffer collects log output written from the server's goroutines.
type syncBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}
