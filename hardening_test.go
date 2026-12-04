package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const startPath = "/video/:/transcode/universal/start.m3u8?session=" + testSession
const segmentPath = "/video/:/transcode/universal/session/" + testSession + "/1/11.m4s"

func TestValidTokenStartIsNeverBlockedByGrants(t *testing.T) {
	gate, _ := accessHarness(t)
	if w := gateRequest(gate, "GET", startPath, "shared-secret", "203.0.113.1"); w.Code != 200 {
		t.Fatal("first start failed")
	}
	// The same client restarts from a new address: forwarded, and the grant follows it.
	if w := gateRequest(gate, "GET", startPath, "shared-secret", "203.0.113.2"); w.Code != 200 {
		t.Fatalf("restart from a new address returned %d", w.Code)
	}
	if w := gateRequest(gate, "GET", segmentPath, "", "203.0.113.2"); w.Code != 200 {
		t.Fatal("grant did not follow the client to its new address")
	}
	if w := gateRequest(gate, "GET", segmentPath, "", "203.0.113.1"); w.Code != 403 {
		t.Fatal("old address kept tokenless access")
	}
	// A different valid token reusing the session is forwarded but cannot take the grant.
	if w := gateRequest(gate, "GET", startPath, "owner-secret", "203.0.113.3"); w.Code != 200 {
		t.Fatalf("second principal's authenticated start returned %d", w.Code)
	}
	if w := gateRequest(gate, "GET", segmentPath, "", "203.0.113.3"); w.Code != 403 {
		t.Fatal("second principal took over another token's session")
	}
	if w := gateRequest(gate, "GET", segmentPath, "", "203.0.113.2"); w.Code != 200 {
		t.Fatal("original holder lost its grant")
	}
	// A full table declines new grants without blocking the authenticated start.
	full, fullCalls := accessHarness(t)
	for i := range maxSessionGrants {
		finish, _ := full.grants.reserve(fmt.Sprintf("session-%016d", i), [32]byte{}, "peer", "video")
		finish(true)
	}
	if w := gateRequest(full, "GET", startPath, "owner-secret", "203.0.113.1"); w.Code != 200 || fullCalls.Load() != 1 {
		t.Fatalf("start with a full grant table returned %d", w.Code)
	}
	if w := gateRequest(full, "GET", segmentPath, "", "203.0.113.1"); w.Code != 403 {
		t.Fatal("full table still produced a grant")
	}
}

func TestOverlappingStartsKeepSuccessfulGrant(t *testing.T) {
	token := sha256.Sum256([]byte("token"))
	hashes := tokenSet{token: "shared"}
	for _, order := range []string{"success-first", "failure-first"} {
		grants := newSessionGrants()
		first, _ := grants.reserve(testSession, token, "peer", "video")
		second, _ := grants.reserve(testSession, token, "peer", "video")
		if order == "success-first" {
			first(true)
			first(false) // the deferred cleanup after a success must be inert
			second(false)
		} else {
			second(false)
			if len(grants.entries) != 1 {
				t.Fatal("failure removed a reservation another start still needs")
			}
			first(true)
		}
		if !grants.allowed(testSession, "peer", "video", hashes) {
			t.Errorf("%s: an overlapping failed start discarded a successful grant", order)
		}
	}
	grants := newSessionGrants()
	first, _ := grants.reserve(testSession, token, "peer", "video")
	second, _ := grants.reserve(testSession, token, "peer", "video")
	first(false)
	second(false)
	if len(grants.entries) != 0 {
		t.Fatal("failed starts left a reservation behind")
	}
}

func TestNonLiteralTokenKeysAreRejected(t *testing.T) {
	gate, calls := accessHarness(t)
	for _, query := range []string{
		"X%2DPlex%2DToken=shared-secret",
		"x-plex-token=shared-secret",
		"X-Plex-Token=shared-secret&X-PLEX-TOKEN=other",
		"a=1&%58-Plex-Token=shared-secret",
	} {
		if w := gateRequest(gate, "GET", "/library/sections?"+query, "", "203.0.113.1"); w.Code != 400 {
			t.Errorf("%s returned %d", query, w.Code)
		}
		// A valid header must not rescue a query Plex might read differently.
		if w := gateRequest(gate, "GET", "/library/sections?"+query, "shared-secret", "203.0.113.1"); w.Code != 400 {
			t.Errorf("%s with header returned %d", query, w.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("a request with a disguised token key reached Plex")
	}
	if w := gateRequest(gate, "GET", "/library/sections?X-Plex-Token=shared-secret&X-Plex-Product=x", "", "203.0.113.1"); w.Code != 200 {
		t.Fatal("literal token key rejected")
	}
}

func TestClientAddressHeadersAreReplaced(t *testing.T) {
	seen := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen <- r.Header }))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	proxy := newProxy(target, time.Second, slog.New(slog.DiscardHandler))
	r := httptest.NewRequest("GET", "https://proxy.example/library", nil)
	r.RemoteAddr = "203.0.113.9:1234"
	for _, name := range []string{"X-Real-IP", "X-Forwarded-For", "Forwarded"} {
		r.Header.Set(name, "127.0.0.1")
	}
	proxy.ServeHTTP(httptest.NewRecorder(), r)
	header := <-seen
	if header.Get("X-Real-IP") != "" || header.Get("Forwarded") != "" || header.Get("X-Forwarded-For") != "203.0.113.9" {
		t.Fatalf("client-supplied address headers reached Plex: %v", header)
	}
}

func upstreamStub(t *testing.T, probeStatus *atomic.Int64) (*http.Client, *url.URL) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Plex-Token") != "" || r.URL.RawQuery != "" {
			t.Error("upstream check sent a credential or query")
		}
		switch r.URL.Path {
		case "/library/sections":
			if r.Header.Get("X-Forwarded-For") != probeClient {
				t.Errorf("probe was not sent as a forwarded request: %q", r.Header.Get("X-Forwarded-For"))
			}
			w.WriteHeader(int(probeStatus.Load()))
		case "/identity":
			fmt.Fprintf(w, `<MediaContainer machineIdentifier="%s" claimed="1" version="1.2.3"/>`, strings.Repeat("a", 40))
		default:
			t.Errorf("unexpected upstream check path %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	target, _ := url.Parse(server.URL)
	return server.Client(), target
}

func TestUpstreamMustRequireAuthentication(t *testing.T) {
	var status atomic.Int64
	client, target := upstreamStub(t, &status)
	status.Store(401)
	if identity, err := checkUpstream(client, target); err != nil || !strings.Contains(string(identity), `version="1.2.3"`) {
		t.Fatalf("protected upstream rejected: %v", err)
	}
	status.Store(200)
	if _, err := checkUpstream(client, target); !errors.Is(err, errUpstreamOpen) {
		t.Fatalf("open upstream accepted: %v", err)
	}
	status.Store(503)
	if _, err := checkUpstream(client, target); err == nil || errors.Is(err, errUpstreamOpen) {
		t.Fatalf("unready upstream misreported: %v", err)
	}
}

func TestStartupWaitsForPlexButNotForAnOpenOne(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	attempts := 0
	identity, err := waitForUpstream(t.Context(), func() ([]byte, error) {
		if attempts++; attempts < 3 {
			return nil, errors.New("starting")
		}
		return []byte("identity"), nil
	}, time.Millisecond, logger)
	if err != nil || string(identity) != "identity" || attempts != 3 {
		t.Fatalf("did not wait for Plex: %q, %v after %d attempts", identity, err, attempts)
	}
	attempts = 0
	_, err = waitForUpstream(t.Context(), func() ([]byte, error) { attempts++; return nil, errUpstreamOpen }, time.Millisecond, logger)
	if !errors.Is(err, errUpstreamOpen) || attempts != 1 {
		t.Fatal("kept retrying an open upstream")
	}
}

func TestPerAddressConnectionLimit(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := limitPerAddress(inner, 2)
	defer listener.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	dial := func() net.Conn {
		conn, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	take := func() net.Conn {
		select {
		case conn := <-accepted:
			return conn
		case <-time.After(5 * time.Second):
			t.Fatal("connection within the limit was not accepted")
			return nil
		}
	}
	dial()
	dial()
	first := take()
	take()
	// The third connection is closed by the listener instead of being served.
	third := dial()
	third.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := third.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("connection over the limit was not closed: %v", err)
	}
	select {
	case <-accepted:
		t.Fatal("connection over the limit was served")
	default:
	}
	// Closing twice must free exactly one slot.
	first.Close()
	first.Close()
	dial()
	take()
	extra := dial()
	extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("double close freed more than one slot: %v", err)
	}
}

func TestSessionResourceAcceptsOnlyClientParameters(t *testing.T) {
	gate, calls := accessHarness(t)
	gateRequest(gate, "GET", startPath, "shared-secret", "203.0.113.1")
	playlist := "/video/:/transcode/universal/session/" + testSession + "/base/index.m3u8"
	for _, query := range []string{"X-Plex-Incomplete-Segments=1", "X-Plex-Product=Plex%20Web&X-Plex-Client-Identifier=abc", "X-Plex-Flag"} {
		if w := gateRequest(gate, "GET", playlist+"?"+query, "", "203.0.113.1"); w.Code != 200 {
			t.Errorf("%s returned %d", query, w.Code)
		}
	}
	before := calls.Load()
	for _, query := range []string{
		"url=http://internal", "X-Plex-Product=x&path=/library", "X-Plex-=1", "X-Plex-A%2Fb=1", "x-plex-product=1",
		"X%2DPlex-Product=1", "X-Plex-Product=1&", "=1", "X-Plex-Pad=" + strings.Repeat("a", 2048),
		"X-Plex-Token=unknown-secret", "X-Plex-Token=", "X-Plex-Product=1&X-PLEX-TOKEN=shared-secret",
	} {
		if w := gateRequest(gate, "GET", playlist+"?"+query, "", "203.0.113.1"); w.Code != 403 && w.Code != 400 {
			t.Errorf("%.40s returned %d", query, w.Code)
		}
	}
	if calls.Load() != before {
		t.Fatal("a tokenless request with other query parameters reached Plex")
	}
	// Client parameters do not help without a grant.
	if w := gateRequest(gate, "GET", playlist+"?X-Plex-Product=1", "", "203.0.113.2"); w.Code != 403 {
		t.Fatal("client parameters bypassed the address check")
	}
}

func TestSessionDenialsExplainThemselves(t *testing.T) {
	var logs bytes.Buffer
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	tokens := testTokenStore(t)
	gate := withAccessLog(newAccessGate(newProxy(target, time.Second, testLogger(&logs)), tokens, nil), tokens.tokens, newAccessLogger(&logs))
	gateRequest(gate, "GET", startPath, "shared-secret", "203.0.113.1")
	if !strings.Contains(logs.String(), "status=200 result=forwarded token=shared") || !strings.Contains(logs.String(), "session="+testSession+" grant=created") {
		t.Fatalf("playback start: %s", logs.String())
	}
	base := "/video/:/transcode/universal/session/" + testSession
	for _, test := range []struct{ path, peer, want string }{
		{base + "/base/index.m3u8?private-query=1", "203.0.113.1", "reason=session_query"},
		{base + "/private-dir/...", "203.0.113.1", "result=rejected reason=session_name"},
		{base + "/base/private%C3%A9.vtt", "203.0.113.1", "result=rejected reason=session_name"},
		{base + "/0/1/2/3/4/5/6/7/8.m4s", "203.0.113.1", "result=rejected reason=session_depth"},
		{base + "/1/11.m4s", "203.0.113.2", "result=rejected reason=grant_address"},
		{strings.Replace(base, testSession, "ffffffffffffffffffffffff", 1) + "/1/11.m4s", "203.0.113.1", "result=rejected reason=no_grant"},
	} {
		logs.Reset()
		if w := gateRequest(gate, "GET", test.path, "", test.peer); w.Code != 403 {
			t.Errorf("%s returned %d", test.path, w.Code)
		}
		if !strings.Contains(logs.String(), test.want) {
			t.Errorf("want %q in %s", test.want, logs.String())
		}
		if strings.Contains(logs.String(), "private-query") {
			t.Error("denial log exposes the query string")
		}
	}
}

func TestPathRestriction(t *testing.T) {
	for path, want := range map[string]bool{
		"/": true, "/identity": true, "/library/sections/1/all": true, "/hubs/search": true,
		"/video/:/transcode/universal/start.m3u8": true, "/photo/:/transcode": true,
		"/:/websockets/notifications": true, "/:/websocket/notifications": true, "/:/timeline": true,
		"/tv.plex.providers.epg.cloud:2/grid": true, "/services/ultrablur/colors": true,
		"/player/timeline": false, "/player": false, "/system/services/searchOne": false,
		"/:/plugins/com.example/prefs": false, "/services/other": false, "/librarything": false,
		"/:/timelineX": false, "/video/:/other": false, "": false, "//library": false, "/Library": false,
	} {
		if got := knownPath(path); got != want {
			t.Errorf("knownPath(%q) = %t, want %t", path, got, want)
		}
	}
	var logs bytes.Buffer
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	tokens := testTokenStore(t)
	inner := newAccessGate(newProxy(target, time.Second, slog.New(slog.DiscardHandler)), tokens, nil)
	gate := withAccessLog(inner, tokens.tokens, newAccessLogger(&logs))
	// Refused, and reported without the query string.
	r := httptest.NewRequest("POST", "https://proxy.example/player/timeline?protocol=http://attacker.example", nil)
	r.RemoteAddr = "203.0.113.1:1"
	r.Header.Set(tokenName, "shared-secret")
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, r)
	if w.Code != 404 || !strings.Contains(logs.String(), "method=POST path=/player/timeline status=404 result=rejected reason=invalid_path token=shared") {
		t.Fatalf("undocumented path: %d %s", w.Code, logs.String())
	}
	if strings.Contains(logs.String(), "attacker") || strings.Contains(logs.String(), "shared-secret") {
		t.Fatal("restriction log exposes the query or token")
	}
	for _, token := range []string{"shared-secret", "owner-secret"} {
		if w := gateRequest(gate, "POST", "/player/timeline", token, "203.0.113.1"); w.Code != 404 {
			t.Errorf("%s reached an undocumented path: %d", token, w.Code)
		}
		if w := gateRequest(gate, "GET", "/library/sections", token, "203.0.113.1"); w.Code != 200 {
			t.Errorf("%s was refused a documented path: %d", token, w.Code)
		}
	}
	if w := gateRequest(gate, "GET", startPath, "shared-secret", "203.0.113.1"); w.Code != 200 {
		t.Fatal("restriction broke playback start")
	}
}

func TestDotSegmentsCannotLeaveADocumentedPath(t *testing.T) {
	for path, want := range map[string]bool{
		"/library/../player/timeline": true, "/library/%2e%2e/player": true, "/library/.%2E/player": true,
		"/library/./sections": true, "/library/..": true, "/library/x%2F..%2Fplayer": true,
		"/library/x%5C..%5Cplayer": true, "/library/%zz": true,
		"/library/sections/1/all": false, "/library/parts/1/2/It%27s...mkv": false, "/library/parts/1/2/.hidden": false,
		"/library/metadata/plex%3A%2F%2Fshow%2F5d9c": false, "/library/sections/": false, "/": false,
	} {
		if got := hasDotSegment(path); got != want {
			t.Errorf("hasDotSegment(%q) = %t, want %t", path, got, want)
		}
	}
	gate, calls := accessHarness(t)
	for _, path := range []string{"/library/../player/timeline", "/library/%2e%2e/player/timeline", "/library/x%2f..%2f..%2fplayer"} {
		if w := gateRequest(gate, "GET", path, "owner-secret", "203.0.113.1"); w.Code != 400 {
			t.Errorf("%s returned %d", path, w.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("a path with dot segments reached Plex")
	}
}

func TestIPv6ClientsAreLimitedByNetwork(t *testing.T) {
	for address, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", "::ffff:203.0.113.7": "203.0.113.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::", "2001:db8:1:2::9": "2001:db8:1:2::",
		"2001:db8:1:3::9": "2001:db8:1:3::", "fe80::1%eth0": "fe80::",
	} {
		if got := limitedAddress(netip.MustParseAddr(address)).String(); got != want {
			t.Errorf("limitedAddress(%s) = %s, want %s", address, got, want)
		}
	}
}
