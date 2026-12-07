package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

// accessLine serves one request through the access log and returns its line.
func accessLine(r *http.Request, tokens tokenSet, handler http.HandlerFunc) string {
	var output bytes.Buffer
	withAccessLog(handler, func() tokenSet { return tokens }, newAccessLogger(&output)).ServeHTTP(httptest.NewRecorder(), r)
	return output.String()
}

func TestAccessLineIdentifiesRequestsWithoutCredentials(t *testing.T) {
	query := url.Values{
		"X-Plex-Token": {"bearer-secret"}, "X-Plex-Product": {"Plex Web"},
		"X-Plex-Client-Identifier": {"client-secret"}, "session": {"session-id"},
	}
	request := httptest.NewRequest("GET", "https://example/video/:/transcode/universal/start.m3u8?"+query.Encode(), nil)
	request.RemoteAddr = "203.0.113.9:1234"
	request.Host = "plex2.home.soffian.org:32443"
	request.Header.Set("Authorization", "Bearer authorization-secret")
	request.Header.Set("Cookie", "session=cookie-secret")
	line := accessLine(request, nil, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("12345")) })
	wantReference := valueReference("bearer-secret")
	want := "id=1 client=203.0.113.9 host=plex2.home.soffian.org:32443 method=GET path=/video/:/transcode/universal/start.m3u8 status=200 result=forwarded token=unknown token_ref=" + wantReference + ` app="Plex Web" ms=`
	if !strings.HasPrefix(line, "time=") || !strings.Contains(line, want) || !strings.HasSuffix(line, " bytes=5\n") || strings.Count(line, "\n") != 1 {
		t.Errorf("access line = %q, want it to contain %q", line, want)
	}
	for _, unwanted := range []string{"level=", "msg=", "bearer-secret", "client-secret", "authorization-secret", "cookie-secret", "X-Plex-Token", query.Encode()} {
		if strings.Contains(line, unwanted) {
			t.Errorf("access line contains %q: %s", unwanted, line)
		}
	}
}

func TestAccessLineReportsWhatTheClientReceived(t *testing.T) {
	ambiguous := httptest.NewRequest("GET", "/?X-Plex-Token=a&X-Plex-Token=b", nil)
	if line := accessLine(ambiguous, nil, func(http.ResponseWriter, *http.Request) {}); !strings.Contains(line, "status=200 result=forwarded token=ambiguous ms=") {
		t.Errorf("ambiguous credentials: %s", line)
	}
	rejected := httptest.NewRequest("POST", "/library/sections", nil)
	line := accessLine(rejected, nil, func(w http.ResponseWriter, r *http.Request) {
		record := recordOf(r)
		record.result, record.reason = resultRejected, "no_token"
		http.Error(w, "Forbidden", http.StatusForbidden)
	})
	if !strings.Contains(line, "method=POST path=/library/sections status=403 result=rejected reason=no_token token=none ms=") {
		t.Errorf("rejection: %s", line)
	}
	long := httptest.NewRequest("GET", "/", nil)
	long.Header.Set("X-Plex-Product", strings.Repeat("p", 100))
	if line := accessLine(long, nil, func(http.ResponseWriter, *http.Request) {}); !strings.Contains(line, "app="+strings.Repeat("p", 40)+"… ") {
		t.Errorf("long product name: %s", line)
	}
	var output bytes.Buffer
	panicking := withAccessLog(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret-value") }), func() tokenSet { return nil }, newAccessLogger(&output))
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the access log swallowed a panic")
			}
		}()
		panicking.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	}()
	if !strings.Contains(output.String(), "error=panic") || strings.Contains(output.String(), "secret-value") {
		t.Errorf("panic: %s", &output)
	}
}

func TestFailureReasonsAreSanitized(t *testing.T) {
	for _, test := range []struct {
		err  error
		want string
	}{{context.Canceled, "canceled"}, {context.DeadlineExceeded, "timeout"},
		{io.ErrUnexpectedEOF, "unexpected_eof"}, {syscall.ECONNREFUSED, "connection_refused"},
		{syscall.ECONNRESET, "connection_reset"}, {errors.New("credential-secret"), "other"}} {
		if got := failureReason(test.err); got != test.want {
			t.Errorf("reason = %s, want %s", got, test.want)
		}
	}
}

func TestProxyClientCancellationLogged(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hello"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()
	proxy, logs, done := testProxy(t, upstream.URL, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, "GET", proxy.URL, nil)
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var first [5]byte
	if _, err := io.ReadFull(response.Body, first[:]); err != nil {
		t.Fatal(err)
	}
	cancel()
	response.Body.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not stop after client cancellation")
	}
	if !strings.Contains(logs.String(), "status=200 result=forwarded") || !strings.Contains(logs.String(), "error=client_closed") {
		t.Fatalf("missing cancellation diagnostics: %s", logs)
	}
}

func TestDiagnosticsPreserveProtocolUpgrade(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer connection.Close()
		connection.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(stream, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		stream.Flush()
		var payload [4]byte
		if _, err := io.ReadFull(stream, payload[:]); err != nil {
			t.Error(err)
			return
		}
		stream.Write(payload[:])
		stream.Flush()
	}))
	defer upstream.Close()
	proxy, logs, done := testProxy(t, upstream.URL, time.Second)
	connection, err := net.Dial("tcp", strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(connection, "GET /:/websockets/notifications HTTP/1.1\r\nHost: example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != 101 {
		t.Fatalf("protocol upgrade failed: %v, %v", response, err)
	}
	connection.Write([]byte("ping"))
	var payload [4]byte
	if _, err := io.ReadFull(reader, payload[:]); err != nil || string(payload[:]) != "ping" {
		t.Fatalf("upgraded connection lost duplex I/O: %q, %v", payload, err)
	}
	connection.Close()
	<-done
	if !strings.Contains(logs.String(), "path=/:/websockets/notifications status=101 result=forwarded") || strings.Contains(logs.String(), "bytes=") || strings.Contains(logs.String(), "error=") {
		t.Fatalf("missing upgrade lifetime diagnostics: %s", logs)
	}
}
