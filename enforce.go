package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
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
// from an outside client and optionally fetches the public identity to serve
// locally. The probe carries X-Forwarded-For like every request the proxy
// forwards, because Plex judges a forwarded request by that address rather
// than by the proxy's own. It runs once, at startup; restart plexproxy after
// upgrading or reconfiguring Plex.
func checkUpstream(client *http.Client, target *url.URL, needIdentity bool) (*cachedIdentity, error) {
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
	if needIdentity {
		return cacheIdentity(client, target)
	}
	return nil, nil
}

// waitForUpstream retries until Plex is reachable and verified. It gives up
// only when Plex is open, which no amount of waiting repairs.
func waitForUpstream(ctx context.Context, check func() (*cachedIdentity, error), interval time.Duration, logger *slog.Logger) (*cachedIdentity, error) {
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

type cachedIdentity struct {
	xml, json []byte
}

func cacheIdentity(client *http.Client, target *url.URL) (*cachedIdentity, error) {
	identityURL := *target
	identityURL.Path, identityURL.RawPath, identityURL.RawQuery = "/identity", "", ""
	request, err := http.NewRequest(http.MethodGet, identityURL.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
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
	var document struct {
		Identity struct {
			Size       int      `json:"size" xml:"size,attr"`
			APIVersion string   `json:"apiVersion,omitempty" xml:"apiVersion,attr,omitempty"`
			Claimed    *bool    `json:"claimed" xml:"-"`
			XMLClaimed int      `json:"-" xml:"claimed,attr"`
			ID         string   `json:"machineIdentifier" xml:"machineIdentifier,attr"`
			Version    string   `json:"version" xml:"version,attr"`
			XMLName    xml.Name `json:"-" xml:"MediaContainer"`
		} `json:"MediaContainer"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, errors.New("invalid Plex identity response")
	}
	identity := &document.Identity
	if len(identity.ID) != 40 || identity.Claimed == nil || len(identity.Version) > 128 || len(identity.APIVersion) > 128 {
		return nil, errors.New("invalid Plex identity response")
	}
	if strings.ContainsFunc(identity.ID, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) }) {
		return nil, errors.New("invalid Plex machine identifier")
	}
	// PMS encodes claimed as a JSON boolean and an XML 0 or 1.
	if *identity.Claimed {
		identity.XMLClaimed = 1
	}
	xmlBody, err := xml.Marshal(identity)
	if err != nil {
		return nil, err
	}
	// PMS ends the opening tag and the document with a newline.
	xmlBody = append(bytes.TrimSuffix(xmlBody, []byte("</MediaContainer>")), "\n</MediaContainer>\n"...)
	jsonBody, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return &cachedIdentity{xml: append([]byte(xml.Header), xmlBody...), json: jsonBody}, nil
}

// identityWantsJSON chooses the identity format the way PMS does: the exact
// application/json or application/xml entry in Accept with the highest
// quality decides, the earlier one on a tie, and XML is the default. PMS
// reads a quality only from a ";q=" suffix. It reports false for a quality
// that is not a number from 0 to 1, which PMS handles in ways not worth
// reproducing.
func identityWantsJSON(accept string) (json, valid bool) {
	best := -1.0
	for entry := range strings.SplitSeq(accept, ",") {
		quality := 1.0
		if mediaType, q, found := strings.Cut(entry, ";q="); found {
			entry = mediaType
			var err error
			quality, err = strconv.ParseFloat(strings.TrimSpace(q), 32)
			if err != nil || !(quality >= 0 && quality <= 1) {
				return false, false
			}
		}
		entry = strings.TrimSpace(entry)
		if (entry == "application/json" || entry == "application/xml") && quality > best {
			best, json = quality, entry == "application/json"
		}
	}
	return json, true
}

func isASCIILetterOrDigit(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func isValidSessionID(value string) bool {
	return len(value) >= 16 && len(value) <= 128 &&
		!strings.ContainsFunc(value, func(r rune) bool { return !isASCIILetterOrDigit(r) && r != '-' && r != '_' })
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
	if values := query["session"]; len(values) == 1 && isValidSessionID(values[0]) {
		session = values[0]
	}
	return session, family, true
}

// maxSessionDepth bounds the levels below session/<id>/. It is a sanity limit,
// far above the two levels Plex uses (base/index.m3u8).
const maxSessionDepth = 8

// isPlainName reports whether one path segment names something inside its
// parent directory. It refuses what could leave that directory or confuse a
// path parser: empty segments, "." and "..", and anything outside printable
// ASCII. A percent sign or backslash here would be one that survived URL
// decoding, so those are refused too.
func isPlainName(segment string) bool {
	return segment != "" && len(segment) <= 255 && strings.Trim(segment, ".") != "" &&
		!strings.ContainsFunc(segment, func(r rune) bool { return r < 0x20 || r > 0x7e || r == '%' || r == '\\' })
}

// sessionResourceDenial returns the first reason to reject a session resource
// request, or "" if the request is eligible for a grant check.
func sessionResourceDenial(r *http.Request, session string, resource []string) string {
	switch {
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		return "session_method"
	case !hasOnlyClientParameters(r.URL.RawQuery):
		return "session_query"
	case r.URL.RawPath != "" || strings.ContainsAny(r.URL.Path, "%\\"):
		return "session_encoding"
	case !isValidSessionID(session):
		return "session_id"
	case len(resource) == 0 || len(resource) > maxSessionDepth:
		return "session_depth"
	}
	for _, segment := range resource {
		if !isPlainName(segment) {
			return "session_name"
		}
	}
	return ""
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

// hasOnlyClientParameters reports whether a tokenless session request's query is
// empty or holds nothing but X-Plex-* client parameters, which browsers' media
// players append to playlist requests. Plex reads those parameters from
// headers as well, so accepting them in the query exposes nothing new.
func hasOnlyClientParameters(rawQuery string) bool {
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

func (grant sessionGrant) isExpired(now time.Time) bool {
	return now.Sub(grant.lastUsed) >= sessionIdleTTL || now.Sub(grant.created) >= sessionMaxAge
}

// reserve records an authenticated start that is on its way to Plex. The grant
// is unusable until finish(true) reports that Plex accepted a start; finish is
// safe to call more than once and only the first call counts.
//
// It declines, returning false, when another token already holds the session
// or the table is full.
//
// The same token arriving from a new address or media type takes over the
// session, so a client that changes networks can restart playback.
func (grants *sessionGrants) reserve(session string, token tokenDigest, peer, family string) (func(bool), bool) {
	grants.mu.Lock()
	defer grants.mu.Unlock()
	now := grants.now()
	for key, grant := range grants.entries {
		if grant.isExpired(now) {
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

// authorize returns the ID of the grant permitting the request, or a reason
// for rejecting it. A successful response can renew only that grant.
func (grants *sessionGrants) authorize(session, peer, family string, tokens tokenSet) (id uint64, reason string) {
	grants.mu.Lock()
	defer grants.mu.Unlock()
	key := sha256.Sum256([]byte(session))
	grant, exists := grants.entries[key]
	switch {
	case !exists:
		return 0, "no_grant"
	case grant.isExpired(grants.now()):
		delete(grants.entries, key)
		return 0, "grant_expired"
	case !tokens[grant.token].class.isAuthorized():
		delete(grants.entries, key)
		return 0, "grant_token_revoked"
	case !grant.active:
		return 0, "grant_pending"
	case grant.peer != peer:
		return 0, "grant_address"
	case grant.family != family:
		return 0, "grant_media_type"
	}
	return grant.id, ""
}

func (grants *sessionGrants) touch(session string, id uint64) {
	grants.mu.Lock()
	defer grants.mu.Unlock()
	key := sha256.Sum256([]byte(session))
	if grant, exists := grants.entries[key]; exists && grant.id == id {
		grant.lastUsed = grants.now()
		grants.entries[key] = grant
	}
}

type accessGate struct {
	next     http.Handler
	tokens   *tokenStore
	identity *cachedIdentity
	grants   *sessionGrants
}

func newAccessGate(next http.Handler, tokens *tokenStore, identity *cachedIdentity) *accessGate {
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
	case found.class.isAuthorized():
		gate.serveAuthorized(w, r, found)
	case readOnly && r.URL.Path == "/identity":
		json, valid := identityWantsJSON(r.Header.Get("Accept"))
		if !valid {
			gate.reject(w, r, http.StatusBadRequest, "invalid_accept")
			return
		}
		recordOf(r).result = resultAnswered
		localCORS(w, r)
		w.Header().Add("Vary", "Accept")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Plex-Protocol", "1.0")
		body, contentType := gate.identity.xml, "text/xml;charset=utf-8"
		if json {
			body, contentType = gate.identity.json, "application/json"
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			w.Write(body)
		}
	case readOnly && (r.URL.Path == "/" || r.URL.Path == "/web" || r.URL.Path == "/web/" || r.URL.Path == "/web/index.html"):
		recordOf(r).result = resultAnswered
		http.Redirect(w, r, "https://app.plex.tv/desktop/", http.StatusFound)
	default:
		gate.serveSession(w, r, tokens)
	}
}

// serveAuthorized forwards a request that carries a valid token, unless its
// path is outside the documented API or could resolve to something outside
// it. A playback start additionally reserves tokenless access to that
// session's media.
func (gate *accessGate) serveAuthorized(w http.ResponseWriter, r *http.Request, found credential) {
	if hasDotSegment(r.URL.EscapedPath()) {
		gate.reject(w, r, http.StatusBadRequest, "path_traversal")
		return
	}
	if !isKnownPath(r.URL.Path) {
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
	family, rest, ok := transcodeRoute(r.URL.Path)
	if !ok || len(rest) < 2 || rest[0] != "session" {
		gate.reject(w, r, http.StatusForbidden, "no_token")
		return
	}
	session := rest[1]
	if reason := sessionResourceDenial(r, session, rest[2:]); reason != "" {
		gate.reject(w, r, http.StatusForbidden, reason)
		return
	}
	id, reason := gate.grants.authorize(session, requestPeer(r), family, tokens)
	if reason != "" {
		gate.reject(w, r, http.StatusForbidden, reason)
		return
	}
	gate.next.ServeHTTP(w, onUpstreamResponse(r, func(status int) {
		if isSuccess(status) {
			gate.grants.touch(session, id)
		}
	}))
}
