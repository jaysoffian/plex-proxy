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

func (grants *sessionGrants) allows(session, peer, family string, tokens tokenSet) bool {
	_, reason := grants.authorize(session, peer, family, tokens)
	return reason == ""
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
	if err := writeTokenHashes(gate.tokens.path, tokenSet{sha256.Sum256([]byte("owner-secret")): {class: "owner"}}, fileOptions{}); err != nil {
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
	hashes := tokenSet{token: {class: "shared"}}
	finish, ok := grants.reserve(testSession, token, "peer", "video")
	if !ok || grants.allows(testSession, "peer", "video", hashes) {
		t.Fatal("pending reservation is already usable")
	}
	finish(true)
	if !grants.allows(testSession, "peer", "video", hashes) {
		t.Fatal("successful start did not activate grant")
	}
	now = now.Add(sessionIdleTTL)
	if grants.allows(testSession, "peer", "video", hashes) {
		t.Fatal("idle session did not expire")
	}
	finish, _ = grants.reserve(testSession, token, "peer", "video")
	finish(true)
	id, reason := grants.authorize(testSession, "peer", "video", hashes)
	if reason != "" {
		t.Fatal(reason)
	}
	for range int(sessionMaxAge / (5 * time.Minute)) {
		now = now.Add(5 * time.Minute)
		grants.touch(testSession, id)
	}
	if grants.allows(testSession, "peer", "video", hashes) {
		t.Fatal("active session exceeded its maximum age")
	}
}

func TestLateResourceResponseCannotRenewReplacementGrant(t *testing.T) {
	gate, _ := accessHarness(t)
	now := time.Now()
	gate.grants.now = func() time.Time { return now }
	const oldPeer, newPeer = "203.0.113.1", "203.0.113.2"
	start := func(peer string) {
		t.Helper()
		if w := gateRequest(gate, "GET", startPath, "shared-secret", peer); w.Code != http.StatusOK {
			t.Fatalf("start from %s returned %d", peer, w.Code)
		}
	}
	start(oldPeer)
	// Hold the resource response headers until the client restarts elsewhere.
	proxy := gate.next
	gate.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == segmentPath && requestPeer(r) == oldPeer {
			start(newPeer)
			now = now.Add(sessionIdleTTL / 2)
		}
		proxy.ServeHTTP(w, r)
	})
	if w := gateRequest(gate, "GET", segmentPath, "", oldPeer); w.Code != http.StatusOK {
		t.Fatalf("in-flight resource returned %d", w.Code)
	}
	if !gate.grants.allows(testSession, newPeer, "video", gate.tokens.tokens()) {
		t.Fatal("replacement grant was not active")
	}
	now = now.Add(sessionIdleTTL / 2)
	if w := gateRequest(gate, "GET", segmentPath, "", newPeer); w.Code != http.StatusForbidden {
		t.Fatalf("late resource response extended the replacement grant: status %d", w.Code)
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
	if grants.allows(testSession, "peer", "video", tokenSet{newToken: {class: "owner"}}) {
		t.Fatal("late response from old start activated a different principal's reservation")
	}
	newFinish(true)
	if !grants.allows(testSession, "peer", "video", tokenSet{newToken: {class: "owner"}}) {
		t.Fatal("new start did not activate its reservation")
	}
}

func TestPlaybackWithTokenInQuery(t *testing.T) {
	gate, calls := accessHarness(t)
	base := "/video/:/transcode/universal/"
	for _, path := range []string{
		base + "decision?session=" + testSession + "&X-Plex-Token=owner-secret",
		base + "start.m3u8?session=" + testSession + "&X-Plex-Token=owner-secret",
		base + "session/" + testSession + "/base/index.m3u8",
		base + "session/" + testSession + "/1/11.m4s",
	} {
		if w := gateRequest(gate, "GET", path, "", "203.0.113.1"); w.Code != 200 {
			t.Fatalf("%s returned %d", path, w.Code)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("Plex received %d of 4 requests", calls.Load())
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
