package main

import (
	"context"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	sessionIdleTTL   = 10 * time.Minute
	sessionMaxAge    = 12 * time.Hour
	maxSessionGrants = 1024
)

// errUpstreamOpen means Plex served a proxied request that carried no token.
// The proxy only checks that a token is listed; Plex must still decide whose
// it is and what it may do.
var errUpstreamOpen = errors.New("PMS served a proxied request without a token")

// probeClient is the outside client the startup probe claims to forward for:
// Google's public DNS, an address nobody has on their own network or on
// Plex's list of addresses allowed without auth. It is only a header value
// sent to Plex.
const probeClient = "8.8.8.8"

// checkUpstream confirms that Plex demands a token for a request forwarded
// from an outside client, then returns the public identity document to serve
// locally. The probe carries X-Forwarded-For like every request the proxy
// forwards, because Plex judges a forwarded request by that address rather
// than by the proxy's own. It runs once, at startup; restart plexproxy after
// upgrading or reconfiguring Plex.
func checkUpstream(client *http.Client, target *url.URL) ([]byte, error) {
	probeURL := *target
	probeURL.Path, probeURL.RawPath, probeURL.RawQuery = "/library/sections", "", ""
	probe, err := http.NewRequest(http.MethodGet, probeURL.String(), nil)
	if err != nil {
		return nil, err
	}
	probe.Header.Set("X-Forwarded-For", probeClient)
	response, err := client.Do(probe)
	if err != nil {
		return nil, errors.New("cannot reach Plex; check upstream connectivity")
	}
	io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	response.Body.Close()
	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		return nil, errUpstreamOpen
	case response.StatusCode != http.StatusUnauthorized:
		return nil, fmt.Errorf("Plex authentication probe returned HTTP %d, want 401", response.StatusCode)
	}
	return cacheIdentity(client, target)
}

// waitForUpstream retries until Plex is reachable and verified. It gives up
// only when Plex is open, which no amount of waiting repairs.
func waitForUpstream(ctx context.Context, check func() ([]byte, error), interval time.Duration, logger *slog.Logger) ([]byte, error) {
	warned := false
	for {
		identity, err := check()
		if err == nil || errors.Is(err, errUpstreamOpen) {
			return identity, err
		}
		if !warned {
			logger.Warn("waiting for Plex", "error", err)
			warned = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func cacheIdentity(client *http.Client, target *url.URL) ([]byte, error) {
	identityURL := *target
	identityURL.Path, identityURL.RawPath, identityURL.RawQuery = "/identity", "", ""
	response, err := client.Get(identityURL.String())
	if err != nil {
		return nil, errors.New("cannot cache Plex identity; check upstream connectivity")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cannot cache Plex identity: HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	if err != nil || len(data) > 64<<10 {
		return nil, errors.New("cannot read Plex identity")
	}
	var identity struct {
		XMLName xml.Name `xml:"MediaContainer"`
		Size    string   `xml:"size,attr"`
		Claimed string   `xml:"claimed,attr"`
		ID      string   `xml:"machineIdentifier,attr"`
		Version string   `xml:"version,attr"`
	}
	if xml.Unmarshal(data, &identity) != nil || len(identity.ID) != 40 || (identity.Claimed != "0" && identity.Claimed != "1") || len(identity.Version) > 128 {
		return nil, errors.New("invalid Plex identity response")
	}
	if strings.ContainsFunc(identity.ID, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) }) {
		return nil, errors.New("invalid Plex machine identifier")
	}
	identity.Size = "0"
	// Marshal only these public identity fields, never the original response.
	return xml.Marshal(identity)
}

func isASCIILetterOrDigit(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func validSessionID(value string) bool {
	return len(value) >= 16 && len(value) <= 128 &&
		!strings.ContainsFunc(value, func(r rune) bool { return !isASCIILetterOrDigit(r) && r != '-' && r != '_' })
}

func numericComponent(value string) bool {
	return value != "" && len(value) <= 12 &&
		!strings.ContainsFunc(value, func(r rune) bool { return r < '0' || r > '9' })
}

func requestPeer(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return peer
}

// transcodeRoute splits /{video,music}/:/transcode/universal/<rest...>. It is
// the one place that recognizes the universal transcoder's path prefix.
func transcodeRoute(path string) (family string, rest []string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 4 || (parts[0] != "video" && parts[0] != "music") || parts[1] != ":" || parts[2] != "transcode" || parts[3] != "universal" {
		return "", nil, false
	}
	return parts[0], parts[4:], true
}

func isStartName(name string) bool {
	switch name {
	case "start", "start.m3u8", "start.mpd", "start.mp4", "start.mkv", "start.mp3", "start.aac":
		return true
	}
	return false
}

// transcodeStart reports whether r starts playback. session is empty when the
// start does not carry exactly one acceptable session identifier.
func transcodeStart(r *http.Request, query url.Values) (session, family string, ok bool) {
	family, rest, ok := transcodeRoute(r.URL.Path)
	if !ok || r.Method != http.MethodGet || r.URL.RawPath != "" || len(rest) != 1 || !isStartName(rest[0]) {
		return "", "", false
	}
	if values := query["session"]; len(values) == 1 && validSessionID(values[0]) {
		session = values[0]
	}
	return session, family, true
}

// maxSessionDepth bounds the levels below session/<id>/. It is a sanity limit,
// far above the two levels Plex uses (base/index.m3u8).
const maxSessionDepth = 8

// plainName reports whether one path segment names something inside its
// parent directory. Only what could leave that directory or confuse a path
// parser is refused: empty segments, "." and "..", and anything outside
// printable ASCII. A percent sign or backslash here would be one that survived
// URL decoding, so those are refused too. Nothing else about the name is
// assumed, because Plex chooses the names.
func plainName(segment string) bool {
	return segment != "" && len(segment) <= 255 && strings.Trim(segment, ".") != "" &&
		!strings.ContainsFunc(segment, func(r rune) bool { return r < 0x20 || r > 0x7e || r == '%' || r == '\\' })
}

// sessionResource recognizes a tokenless request for a file inside one
// transcode session's directory. Plex invents those file names and hands them
// to players inside playlists, so they are not enumerated here. What is
// enforced is only that the request stays inside that directory; see
// plainName. Whether the session may be used at all is the grant's decision,
// not this function's.
//
// problem is empty for an eligible request and otherwise a fixed label naming
// the first rule the request broke.
func sessionResource(r *http.Request) (session, family, problem string) {
	family, rest, ok := transcodeRoute(r.URL.Path)
	switch {
	case !ok || len(rest) < 2 || rest[0] != "session":
		return "", "", "not_session_path"
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		return "", "", "session_method"
	case !clientParametersOnly(r.URL.RawQuery):
		return "", "", "session_query"
	case r.URL.RawPath != "" || strings.ContainsAny(r.URL.Path, "%\\"):
		return "", "", "session_encoding"
	case !validSessionID(rest[1]):
		return "", "", "session_id"
	case len(rest) < 3 || len(rest) > 2+maxSessionDepth:
		return "", "", "session_depth"
	case !slices.ContainsFunc(rest[2:], func(segment string) bool { return !plainName(segment) }):
		return rest[1], family, ""
	}
	return "", "", "session_name"
}

// queryParameters counts the parameters in a raw query and how many of them
// are literal X-Plex-* client parameters other than the token.
func queryParameters(rawQuery string) (total, client int) {
	if rawQuery == "" {
		return 0, 0
	}
	for pair := range strings.SplitSeq(rawQuery, "&") {
		total++
		key, _, _ := strings.Cut(pair, "=")
		name, found := strings.CutPrefix(key, "X-Plex-")
		if found && name != "" && key != tokenName && !strings.ContainsFunc(name, func(r rune) bool { return !isASCIILetterOrDigit(r) && r != '-' }) {
			client++
		}
	}
	return total, client
}

// clientParametersOnly reports whether a tokenless session request's query is
// empty or holds nothing but X-Plex-* client parameters, which browsers' media
// players append to playlist requests. Plex reads those parameters from
// headers as well, and headers are not restricted here, so accepting them in
// the query exposes nothing new. Any other parameter is refused, including an
// empty X-Plex-Token.
func clientParametersOnly(rawQuery string) bool {
	total, client := queryParameters(rawQuery)
	return total == client && len(rawQuery) <= 2048
}

type sessionGrant struct {
	token             tokenDigest
	peer, family      string
	created, lastUsed time.Time
	active            bool
	pending           int    // authenticated starts still awaiting Plex
	id                uint64 // distinguishes this grant from a later one for the same session
}

type sessionGrants struct {
	mu      sync.Mutex
	entries map[tokenDigest]sessionGrant
	now     func() time.Time
	nextID  uint64
}

func newSessionGrants() *sessionGrants {
	return &sessionGrants{entries: make(map[tokenDigest]sessionGrant), now: time.Now}
}

func (grant sessionGrant) expired(now time.Time) bool {
	return now.Sub(grant.lastUsed) >= sessionIdleTTL || now.Sub(grant.created) >= sessionMaxAge
}

// reserve records an authenticated start that is on its way to Plex. The grant
// is unusable until finish(true) reports that Plex accepted a start; finish is
// safe to call more than once and only the first call counts.
//
// It declines, returning false, when another token already holds the session
// or the table is full. Declining never blocks the caller's own request, which
// carries a valid token; it only means no tokenless access is added.
//
// The same token arriving from a new address or media type takes over the
// session, so a client that changes networks can restart playback.
func (grants *sessionGrants) reserve(session string, token tokenDigest, peer, family string) (func(bool), bool) {
	grants.mu.Lock()
	defer grants.mu.Unlock()
	now := grants.now()
	for key, grant := range grants.entries {
		if grant.expired(now) {
			delete(grants.entries, key)
		}
	}
	if peer == "" {
		return nil, false
	}
	key := sha256.Sum256([]byte(session))
	grant, exists := grants.entries[key]
	switch {
	case exists && grant.token != token:
		return nil, false
	case exists && (grant.peer != peer || grant.family != family):
		exists = false // replaced below; the table does not grow
	case !exists && len(grants.entries) >= maxSessionGrants:
		return nil, false
	}
	if !exists {
		grants.nextID++
		grant = sessionGrant{token: token, peer: peer, family: family, created: now, lastUsed: now, id: grants.nextID}
	}
	grant.pending++
	grants.entries[key] = grant
	id, finished := grant.id, false
	return func(success bool) {
		grants.mu.Lock()
		defer grants.mu.Unlock()
		if finished {
			return
		}
		finished = true
		current, ok := grants.entries[key]
		if !ok || current.id != id {
			return
		}
		current.pending--
		if success {
			current.active, current.lastUsed = true, grants.now()
		}
		if !current.active && current.pending == 0 {
			delete(grants.entries, key)
			return
		}
		grants.entries[key] = current
	}, true
}

func (grants *sessionGrants) allowed(session, peer, family string, tokens tokenSet) bool {
	return grants.denial(session, peer, family, tokens) == ""
}

// denial returns "" when the grant permits the request and otherwise a fixed
// label for the reason it does not.
func (grants *sessionGrants) denial(session, peer, family string, tokens tokenSet) string {
	grants.mu.Lock()
	defer grants.mu.Unlock()
	key := sha256.Sum256([]byte(session))
	grant, exists := grants.entries[key]
	switch {
	case !exists:
		return "no_grant"
	case grant.expired(grants.now()):
		delete(grants.entries, key)
		return "grant_expired"
	case !tokens[grant.token].authorized():
		delete(grants.entries, key)
		return "grant_token_revoked"
	case !grant.active:
		return "grant_pending"
	case grant.peer != peer:
		return "grant_address"
	case grant.family != family:
		return "grant_media_type"
	}
	return ""
}

func (grants *sessionGrants) touch(session string) {
	grants.mu.Lock()
	defer grants.mu.Unlock()
	key := sha256.Sum256([]byte(session))
	if grant, exists := grants.entries[key]; exists {
		grant.lastUsed = grants.now()
		grants.entries[key] = grant
	}
}

type accessGate struct {
	next     http.Handler
	tokens   *tokenStore
	identity []byte
	grants   *sessionGrants
}

func newAccessGate(next http.Handler, tokens *tokenStore, identity []byte) *accessGate {
	return &accessGate{next: next, tokens: tokens, identity: identity, grants: newSessionGrants()}
}

// localCORS lets the hosted web app, or a page served from plexproxy's own
// origin, read a response plexproxy produced itself.
func localCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" || origin != "https://app.plex.tv" && origin != "https://"+r.Host {
		return
	}
	var allowed []string
	for header := range strings.SplitSeq(r.Header.Get("Access-Control-Request-Headers"), ",") {
		header = strings.TrimSpace(header)
		lower := strings.ToLower(header)
		named := lower == "accept" || lower == "content-type" || lower == "range" || strings.HasPrefix(lower, "x-plex-")
		if named && !strings.ContainsFunc(header, func(r rune) bool { return !isASCIILetterOrDigit(r) && r != '-' }) {
			allowed = append(allowed, header)
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Add("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", strings.Join(allowed, ", "))
	w.Header().Set("Access-Control-Max-Age", "600")
}

func (gate *accessGate) reject(w http.ResponseWriter, r *http.Request, status int, reason string) {
	record := recordOf(r)
	record.result, record.reason = resultRejected, reason
	localCORS(w, r)
	http.Error(w, http.StatusText(status), status)
}

func isSuccess(status int) bool { return status >= 200 && status < 300 }

func (gate *accessGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	found, tokens := recordOf(r).inspect(r, gate.tokens.tokens)
	readOnly := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case found.class == classMalformed || found.class == classAmbiguous:
		gate.reject(w, r, http.StatusBadRequest, string(found.class))
	case r.Method == http.MethodOptions:
		recordOf(r).result = resultAnswered
		localCORS(w, r)
		w.WriteHeader(http.StatusNoContent)
	case found.class == classUnknown:
		gate.reject(w, r, http.StatusForbidden, "unknown_token")
	case found.class.authorized():
		gate.serveAuthorized(w, r, found)
	case readOnly && r.URL.Path == "/identity":
		recordOf(r).result = resultAnswered
		localCORS(w, r)
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			w.Write(gate.identity)
		}
	case readOnly && (r.URL.Path == "/" || r.URL.Path == "/web" || r.URL.Path == "/web/" || r.URL.Path == "/web/index.html"):
		recordOf(r).result = resultAnswered
		http.Redirect(w, r, "https://app.plex.tv/desktop/", http.StatusFound)
	default:
		gate.serveSession(w, r, tokens)
	}
}

// serveAuthorized forwards a request that carries a valid token, unless its
// path is outside the documented API or could resolve to something outside it. A playback start additionally reserves
// tokenless access to that session's media.
func (gate *accessGate) serveAuthorized(w http.ResponseWriter, r *http.Request, found credential) {
	if hasDotSegment(r.URL.EscapedPath()) {
		gate.reject(w, r, http.StatusBadRequest, "path_traversal")
		return
	}
	if !knownPath(r.URL.Path) {
		gate.reject(w, r, http.StatusNotFound, "invalid_path")
		return
	}
	session, family, start := transcodeStart(r, found.query)
	if !start {
		gate.next.ServeHTTP(w, r)
		return
	}
	if session == "" {
		gate.reject(w, r, http.StatusBadRequest, "invalid_session")
		return
	}
	// The token is valid, so the start is forwarded either way. Only the
	// tokenless follow-up access depends on the reservation.
	record := recordOf(r)
	record.session = session
	finish, reserved := gate.grants.reserve(session, sha256.Sum256([]byte(found.token)), requestPeer(r), family)
	if !reserved {
		record.grant = "declined"
		gate.next.ServeHTTP(w, r)
		return
	}
	defer finish(false)
	gate.next.ServeHTTP(w, onUpstreamResponse(r, func(status int) {
		if isSuccess(status) {
			finish(true)
			record.grant = "created"
		}
	}))
}

// serveSession handles a tokenless request, which is forwarded only when it
// names a media resource of a session its address already started.
func (gate *accessGate) serveSession(w http.ResponseWriter, r *http.Request, tokens tokenSet) {
	session, family, problem := sessionResource(r)
	if problem == "" {
		problem = gate.grants.denial(session, requestPeer(r), family, tokens)
	}
	switch problem {
	case "":
	case "not_session_path":
		gate.reject(w, r, http.StatusForbidden, "no_token")
		return
	default:
		gate.reject(w, r, http.StatusForbidden, problem)
		return
	}
	gate.next.ServeHTTP(w, onUpstreamResponse(r, func(status int) {
		if isSuccess(status) {
			gate.grants.touch(session)
		}
	}))
}
