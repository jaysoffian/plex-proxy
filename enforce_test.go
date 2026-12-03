package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testSession = "0123456789abcdef0123456789abcdef"

func accessHarness(t *testing.T) (*accessGate, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("fail") == "1" {
			w.WriteHeader(500)
			return
		}
		io.WriteString(w, "upstream response")
	}))
	t.Cleanup(upstream.Close)
	target, _ := url.Parse(upstream.URL)
	gate := newAccessGate(newProxy(target, time.Second, slog.New(slog.DiscardHandler)), testTokenStore(t), []byte(`<MediaContainer machineIdentifier="cached"/>`))
	return gate, &calls
}

func gateRequest(gate http.Handler, method, path, token, peer string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://proxy.example"+path, nil)
	r.RemoteAddr = peer + ":54321"
	if token != "" {
		r.Header.Set("X-Plex-Token", token)
	}
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, r)
	return w
}

func TestEnforcementRejectsBeforePlex(t *testing.T) {
	gate, calls := accessHarness(t)
	for _, test := range []struct{ method, path, token string }{
		{"GET", "/library/sections", ""},
		{"GET", "/library/sections", "unknown-secret"},
		{"POST", "/library/metadata/123", ""},
		{"GET", "/video/:/transcode/universal/start.m3u8?session=" + testSession, ""},
		{"GET", "/video/:/transcode/universal/session/" + testSession + "/1/11.m4s", ""},
		{"GET", "/identity?X-Plex-Token=invalid", ""},
		{"GET", "/library/sections?X-Plex-Token=a&X-Plex-Token=b", ""},
		{"GET", "/library/sections?broken=%zz", "owner-secret"},
	} {
		w := gateRequest(gate, test.method, test.path, test.token, "203.0.113.1")
		if w.Code != 400 && w.Code != 403 {
			t.Errorf("rejected request returned %d", w.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("rejected requests reached Plex %d times", calls.Load())
	}
	for _, token := range []string{"owner-secret", "shared-secret"} {
		w := gateRequest(gate, "GET", "/library/sections", token, "203.0.113.1")
		if w.Code != 200 || w.Body.String() != "upstream response" {
			t.Fatal("recognized credential did not reach Plex")
		}
	}
}

func TestDiscoveryAndBootstrapStayLocal(t *testing.T) {
	gate, calls := accessHarness(t)
	for _, method := range []string{"GET", "HEAD"} {
		if w := gateRequest(gate, method, "/identity", "", "203.0.113.1"); w.Code != 200 {
			t.Fatal("cached identity unavailable")
		}
		for _, path := range []string{"/", "/web", "/web/index.html"} {
			w := gateRequest(gate, method, path, "", "203.0.113.1")
			if w.Code != 302 || w.Header().Get("Location") != "https://app.plex.tv/desktop/" {
				t.Fatal("web bootstrap did not redirect to the hosted app")
			}
		}
	}
	r := httptest.NewRequest("OPTIONS", "https://proxy.example/library/sections", nil)
	r.Header.Set("Origin", "https://app.plex.tv")
	r.Header.Set("Access-Control-Request-Headers", "X-Plex-Token, X-Plex-Client-Identifier, Range")
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "https://app.plex.tv" || !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "X-Plex-Token") {
		t.Fatal("hosted web app preflight was not handled locally")
	}
	gateRequest(gate, "GET", "/web/arbitrary/asset.js", "", "203.0.113.1")
	if calls.Load() != 0 {
		t.Fatal("unauthenticated bootstrap requests reached Plex")
	}
}

func TestAuthenticatedSessionAllowsOnlyMatchingResources(t *testing.T) {
	gate, calls := accessHarness(t)
	start := "/video/:/transcode/universal/start.m3u8?session=" + testSession
	if w := gateRequest(gate, "GET", start, "shared-secret", "203.0.113.1"); w.Code != 200 {
		t.Fatal("authenticated start failed")
	}
	base := "/video/:/transcode/universal/session/" + testSession
	for _, path := range []string{base + "/base/index.m3u8", base + "/1/11.m4s", base + "/init.mp4", base + "/base/header", base + "/0/header", base + "/base/00001.vtt", base + "/a/b/c/d/e.ts",
		base + "/1/.hidden", base + "/1/a%20b.ts", base + "/1/a:b~c,d+e.ts", base + "/1/" + strings.Repeat("a", 255)} {
		if w := gateRequest(gate, "GET", path, "", "203.0.113.1"); w.Code != 200 {
			t.Errorf("matching resource rejected: %s", path)
		}
	}
	before := calls.Load()
	for _, test := range []struct{ method, path, token, peer string }{
		{"GET", base + "/1/11.m4s", "", "203.0.113.2"},
		{"POST", base + "/1/11.m4s", "", "203.0.113.1"},
		{"GET", base + "/1/11.m4s", "unknown", "203.0.113.1"},
		{"GET", base + "/1/11.m4s?url=arbitrary", "", "203.0.113.1"},
		{"GET", base + "/../index.m3u8", "", "203.0.113.1"},
		{"GET", base + "/1/%2e%2e%2findex.m3u8", "", "203.0.113.1"},
		{"GET", base + "/1/%252e%252e.m4s", "", "203.0.113.1"},
		{"GET", base + "/1/2/3/4/5/6/7/8/9.m4s", "", "203.0.113.1"},
		{"GET", base + "/1/...", "", "203.0.113.1"},
		{"GET", base + "/1/caf%C3%A9.ts", "", "203.0.113.1"},
		{"GET", base + "/1/a%00b.ts", "", "203.0.113.1"},
		{"GET", base + "/1/a%5Cb.ts", "", "203.0.113.1"},
		{"GET", base + "/1/a%2Fb.ts", "", "203.0.113.1"},
		{"GET", base + "/1/..", "", "203.0.113.1"},
		{"GET", base + "/./index.m3u8", "", "203.0.113.1"},
		{"GET", base + "/1//11.m4s", "", "203.0.113.1"},
		{"GET", base + "/1/11.m4s/", "", "203.0.113.1"},
		{"GET", base + "/1/" + strings.Repeat("a", 256), "", "203.0.113.1"},
		{"GET", base, "", "203.0.113.1"},
		{"GET", base + "/", "", "203.0.113.1"},
		{"GET", strings.Replace(base, "/video/", "/music/", 1) + "/1/11.m4s", "", "203.0.113.1"},
		{"GET", "/video/:/transcode/universal/stop?session=" + testSession, "", "203.0.113.1"},
	} {
		if w := gateRequest(gate, test.method, test.path, test.token, test.peer); w.Code != 403 {
			t.Errorf("unsafe session resource returned %d: %s", w.Code, test.path)
		}
	}
	if calls.Load() != before {
		t.Fatal("a rejected session resource reached Plex")
	}
}

func TestFailedStartAndDecisionDoNotGrantAccess(t *testing.T) {
	gate, calls := accessHarness(t)
	base := "/video/:/transcode/universal/"
	gateRequest(gate, "GET", base+"decision?session="+testSession, "owner-secret", "203.0.113.1")
	if w := gateRequest(gate, "GET", base+"session/"+testSession+"/1/1.m4s", "", "203.0.113.1"); w.Code != 403 {
		t.Fatal("decision endpoint created a session grant")
	}
	gateRequest(gate, "GET", base+"start.m3u8?fail=1&session="+testSession, "owner-secret", "203.0.113.1")
	before := calls.Load()
	if w := gateRequest(gate, "GET", base+"session/"+testSession+"/1/1.m4s", "", "203.0.113.1"); w.Code != 403 || calls.Load() != before {
		t.Fatal("failed start created a usable grant")
	}
	if w := gateRequest(gate, "GET", base+"start.m3u8?session=guessable", "owner-secret", "203.0.113.1"); w.Code != 400 || calls.Load() != before {
		t.Fatal("short session identifier reached Plex")
	}
}

func TestRevokedTokenInvalidatesSessionWithoutRestart(t *testing.T) {
	gate, calls := accessHarness(t)
	base := "/video/:/transcode/universal/"
	gateRequest(gate, "GET", base+"start.m3u8?session="+testSession, "shared-secret", "203.0.113.1")
	if err := writeTokenHashes(gate.tokens.path, tokenSet{sha256.Sum256([]byte("owner-secret")): "owner"}, tokenFileOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.tokens.reload(); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	for _, request := range []struct{ path, token string }{{"/library/sections", "shared-secret"}, {base + "session/" + testSession + "/1/1.m4s", ""}} {
		if w := gateRequest(gate, "GET", request.path, request.token, "203.0.113.1"); w.Code != 403 {
			t.Fatal("revoked token or its session still works")
		}
	}
	if calls.Load() != before {
		t.Fatal("revoked credentials reached Plex")
	}
}

func TestSessionExpiryAndPendingReservation(t *testing.T) {
	grants := newSessionGrants()
	now := time.Now()
	grants.now = func() time.Time { return now }
	token := sha256.Sum256([]byte("token"))
	hashes := tokenSet{token: "shared"}
	finish, ok := grants.reserve(testSession, token, "peer", "video")
	if !ok || grants.allowed(testSession, "peer", "video", hashes) {
		t.Fatal("pending reservation is already usable")
	}
	finish(true)
	if !grants.allowed(testSession, "peer", "video", hashes) {
		t.Fatal("successful start did not activate grant")
	}
	now = now.Add(sessionIdleTTL)
	if grants.allowed(testSession, "peer", "video", hashes) {
		t.Fatal("idle session did not expire")
	}
	finish, _ = grants.reserve(testSession, token, "peer", "video")
	finish(true)
	for range int(sessionMaxAge / (5 * time.Minute)) {
		now = now.Add(5 * time.Minute)
		grants.touch(testSession)
	}
	if grants.allowed(testSession, "peer", "video", hashes) {
		t.Fatal("active session exceeded its maximum age")
	}
}

func TestConcurrentSessionCollision(t *testing.T) {
	grants := newSessionGrants()
	var winners atomic.Int64
	var workers sync.WaitGroup
	for i := range 20 {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			token := sha256.Sum256([]byte(fmt.Sprintf("token-%d", index)))
			if finish, ok := grants.reserve(testSession, token, "peer", "video"); ok {
				winners.Add(1)
				finish(true)
			}
		}(i)
	}
	workers.Wait()
	if winners.Load() != 1 {
		t.Fatalf("%d different principals claimed the same session", winners.Load())
	}
}

func TestExpiredStartCannotActivateAReusedSession(t *testing.T) {
	grants := newSessionGrants()
	now := time.Now()
	grants.now = func() time.Time { return now }
	oldToken, newToken := sha256.Sum256([]byte("old")), sha256.Sum256([]byte("new"))
	oldFinish, _ := grants.reserve(testSession, oldToken, "peer", "video")
	now = now.Add(sessionIdleTTL)
	newFinish, ok := grants.reserve(testSession, newToken, "peer", "video")
	if !ok {
		t.Fatal("expired reservation was not reclaimed")
	}
	oldFinish(true)
	if grants.allowed(testSession, "peer", "video", tokenSet{newToken: "owner"}) {
		t.Fatal("late response from old start activated a different principal's reservation")
	}
	newFinish(true)
	if !grants.allowed(testSession, "peer", "video", tokenSet{newToken: "owner"}) {
		t.Fatal("new start did not activate its reservation")
	}
}

func TestSessionGrantLimit(t *testing.T) {
	grants := newSessionGrants()
	token := sha256.Sum256([]byte("token"))
	for i := range maxSessionGrants {
		finish, ok := grants.reserve(fmt.Sprintf("session-%016d", i), token, "peer", "video")
		if !ok {
			t.Fatal("session capacity exhausted early")
		}
		finish(true)
	}
	if _, ok := grants.reserve("session-overflow", token, "peer", "video"); ok {
		t.Fatal("session capacity was not bounded")
	}
}

func TestCapturedSafariAndInfuseFlowsOverTLS(t *testing.T) {
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.HasPrefix(r.URL.Path, "/library/parts/") {
			http.ServeContent(w, r, "movie.mp4", time.Time{}, strings.NewReader("0123456789"))
			return
		}
		io.WriteString(w, "playlist-or-segment")
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	gate := newAccessGate(newProxy(target, time.Second, slog.New(slog.DiscardHandler)), testTokenStore(t), []byte("identity"))
	server := httptest.NewTLSServer(gate)
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	for _, path := range []string{
		"/media/providers?X-Plex-Token=owner-secret",
		"/video/:/transcode/universal/decision?session=" + testSession + "&X-Plex-Token=owner-secret",
		"/video/:/transcode/universal/start.m3u8?session=" + testSession + "&X-Plex-Token=owner-secret",
		"/video/:/transcode/universal/session/" + testSession + "/base/index.m3u8",
		"/video/:/transcode/universal/session/" + testSession + "/1/11.m4s",
	} {
		response, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != 200 {
			t.Fatalf("Safari flow returned %d", response.StatusCode)
		}
	}
	request, _ := http.NewRequest("GET", server.URL+"/library/parts/123/file.mp4", nil)
	request.Header.Set("X-Plex-Token", "owner-secret")
	request.Header.Set("Range", "bytes=0-3")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 206 || string(data) != "0123" {
		t.Fatalf("Infuse range response = %d %q, %v", response.StatusCode, data, err)
	}
	if calls.Load() != 6 {
		t.Fatalf("unexpected upstream request count: %d", calls.Load())
	}
}

func TestCachedIdentityIncludesOnlyPublicFields(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/identity" || r.URL.RawQuery != "" {
			t.Error("identity fetch used an unexpected endpoint")
		}
		fmt.Fprintf(w, `<MediaContainer machineIdentifier="%s" claimed="1" version="1.2.3" authToken="secret"><Secret>private</Secret></MediaContainer>`, strings.Repeat("a", 40))
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	data, err := cacheIdentity(&http.Client{Timeout: time.Second}, target)
	if err != nil || bytes.Contains(data, []byte("secret")) || bytes.Contains(data, []byte("private")) || !bytes.Contains(data, []byte(`version="1.2.3"`)) {
		t.Fatalf("unsafe cached identity: %s, %v", data, err)
	}
}
