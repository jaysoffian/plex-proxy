package main

import (
	"context"
	"crypto/sha256"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

const tokenName = "X-Plex-Token"

type upstreamResponseKey struct{}

// onUpstreamResponse arranges for notify to learn the status Plex returned.
func onUpstreamResponse(r *http.Request, notify func(status int)) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), upstreamResponseKey{}, notify))
}

func notifyUpstreamResponse(r *http.Request, status int) {
	if notify, ok := r.Context().Value(upstreamResponseKey{}).(func(int)); ok {
		notify(status)
	}
}

// presented returns the single value given for name across the header and
// query string. conflict reports a repeated value or two that disagree.
func presented(r *http.Request, query url.Values, name string) (value string, conflict bool) {
	headers, values := r.Header.Values(name), query[name]
	switch {
	case len(headers) > 1 || len(values) > 1:
		return "", true
	case len(headers) == 1 && len(values) == 1 && headers[0] != values[0]:
		return "", true
	case len(headers) == 1:
		return headers[0], false
	case len(values) == 1:
		return values[0], false
	}
	return "", false
}

// credential is the outcome of inspecting a request's token.
type credential struct {
	class  tokenClass
	source string     // where a token appeared: none, header, query or both
	token  string     // the token itself; empty unless exactly one was presented
	query  url.Values // parsed query; nil when malformed
}

func classify(r *http.Request, tokens tokenSet) credential {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return credential{class: classMalformed, source: "query"}
	}
	inHeader, inQuery := len(r.Header.Values(tokenName)) > 0, len(query[tokenName]) > 0
	result := credential{class: classAmbiguous, source: "none", query: query}
	switch {
	case inHeader && inQuery:
		result.source = "both"
	case inHeader:
		result.source = "header"
	case inQuery:
		result.source = "query"
	}
	// Plex must see exactly the credential checked here. A token key spelled
	// any other way (percent-encoded, different case) could be read by one
	// side and missed by the other.
	for pair := range strings.SplitSeq(r.URL.RawQuery, "&") {
		rawKey, _, _ := strings.Cut(pair, "=")
		if rawKey == tokenName {
			continue
		}
		if key, err := url.QueryUnescape(rawKey); err == nil && strings.EqualFold(key, tokenName) {
			result.source = "query"
			return result
		}
	}
	token, conflict := presented(r, query, tokenName)
	if conflict {
		return result
	}
	result.token = token
	switch class, known := tokens[sha256.Sum256([]byte(token))]; {
	case token == "":
		result.class = classNone
	case known:
		result.class = class
	default:
		result.class = classUnknown
	}
	return result
}

// newProxy forwards requests to Plex. Each outcome goes on the request's
// record for the access log; failures to reach Plex also go to the error log.
func newProxy(target *url.URL, headerTimeout time.Duration, logger *slog.Logger) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = headerTimeout
	transport.Proxy = nil // never route Plex traffic through an environment proxy
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = p.In.Host
			p.SetXForwarded()
			// ReverseProxy already dropped the client's Forwarded and
			// X-Forwarded-* headers; this is the other address header Plex
			// may consult when deciding whether a request is local.
			p.Out.Header.Del("X-Real-IP")
			// Preserve the original query and its encoding after the access gate.
			p.Out.URL.RawQuery = p.In.URL.RawQuery
		},
		ModifyResponse: func(response *http.Response) error {
			r := response.Request
			notifyUpstreamResponse(r, response.StatusCode)
			record := recordOf(r)
			record.upstream.status, record.upstream.after = response.StatusCode, time.Since(record.started)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			notifyUpstreamResponse(r, http.StatusBadGateway)
			record := recordOf(r)
			record.upstream.failed = failureReason(err)
			if r.Context().Err() != nil {
				return // the client left first; there is nobody to answer and nothing wrong with Plex
			}
			logger.Warn("Plex did not answer", "id", record.id, "reason", record.upstream.failed, "method", r.Method, "path", loggedPath(r.URL.Path))
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
		// ReverseProxy's own messages can quote URLs, which carry credentials.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}
