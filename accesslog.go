package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// The proxy writes two logs. The access log has exactly one line per request,
// written when the request ends. The error log has everything else: startup,
// token reloads, and failures that need attention.

// What the proxy did with a request.
const (
	resultForwarded = "forwarded"
	resultAnswered  = "answered" // by the proxy itself: /identity, CORS preflight, redirect
	resultRejected  = "rejected"
)

// requestRecord collects what happened to one request for its access-log
// line. It is written only by the goroutine serving that request.
type requestRecord struct {
	id       uint64
	started  time.Time
	tokens   tokenSet    // the token list this request was judged against
	found    *credential // what classify concluded; nil until inspect
	result   string
	reason   string // why a request was rejected
	session  string // transcode session a playback start named
	grant    string // created or declined, for a playback start
	upstream struct {
		status int           // status Plex returned; 0 if none
		after  time.Duration // time until Plex's response headers
		failed string        // why no response came back from Plex
	}
}

// inspect classifies the request's credential once, so the access gate and the
// access log agree even if the token list is replaced in between.
func (record *requestRecord) inspect(r *http.Request, tokens func() tokenSet) (credential, tokenSet) {
	if record.found == nil {
		record.tokens = tokens()
		found := classify(r, record.tokens)
		record.found = &found
	}
	return *record.found, record.tokens
}

type recordKeyType struct{}

// recordOf returns the request's record. A request that did not come through
// withAccessLog gets a throwaway one, so callers never check for nil.
func recordOf(r *http.Request) *requestRecord {
	if record, ok := r.Context().Value(recordKeyType{}).(*requestRecord); ok {
		return record
	}
	return &requestRecord{}
}

// countingWriter records the status and body size sent to the client. Unwrap
// lets http.ResponseController reach Flush and Hijack on the real writer.
type countingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *countingWriter) WriteHeader(status int) {
	if w.status == 0 && status >= 200 { // skip informational responses
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// statusClientClosed is the conventional (nginx) status for a client that
// went away before any response was sent. It appears only in the access log.
const statusClientClosed = 499

func withAccessLog(next http.Handler, tokens func() tokenSet, access *slog.Logger) http.Handler {
	var sequence atomic.Uint64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record := &requestRecord{id: sequence.Add(1), started: time.Now(), result: resultForwarded}
		r = r.WithContext(context.WithValue(r.Context(), recordKeyType{}, record))
		found, _ := record.inspect(r, tokens)
		writer := &countingWriter{ResponseWriter: w}
		defer func() {
			failure := recover()
			logAccess(access, r, found, record, writer, failure)
			if failure != nil {
				panic(failure)
			}
		}()
		next.ServeHTTP(writer, r)
	})
}

func logAccess(access *slog.Logger, r *http.Request, found credential, record *requestRecord, writer *countingWriter, failure any) {
	clientGone := r.Context().Err() != nil
	problem := ""
	switch {
	case failure == http.ErrAbortHandler && clientGone, record.upstream.failed != "" && clientGone:
		problem = "client_closed"
	case failure == http.ErrAbortHandler:
		// ReverseProxy aborts with this sentinel when a body copy breaks.
		problem = "plex_interrupted"
	case failure != nil:
		problem = "panic" // a fixed label, because the panic value can quote URLs
	case record.upstream.failed != "":
		problem = "plex_" + record.upstream.failed
	}
	upgraded := record.upstream.status == http.StatusSwitchingProtocols
	status := writer.status
	switch {
	case status != 0:
	case upgraded:
		status = http.StatusSwitchingProtocols // written to the hijacked connection
	case problem == "client_closed":
		status = statusClientClosed
	case problem == "":
		status = http.StatusOK // net/http's default for a handler that wrote nothing
	}

	attrs := []any{"id", record.id, "client", requestPeer(r), "host", truncated(r.Host, 256), "method", r.Method, "path", loggedPath(r.URL.Path),
		"status", status, "result", record.result}
	if record.reason != "" {
		attrs = append(attrs, "reason", record.reason)
	}
	attrs = append(attrs, "token", string(found.class))
	if found.token != "" {
		attrs = append(attrs, "token_ref", valueReference(found.token))
	}
	if found.user != "" {
		attrs = append(attrs, "user", found.user)
	}
	if device := singleValue(r, found.query, "X-Plex-Device-Name"); device != "" {
		attrs = append(attrs, "device", truncated(device, 128))
	}
	if app := singleValue(r, found.query, "X-Plex-Product"); app != "" {
		attrs = append(attrs, "app", truncated(app, 40))
	}
	if record.session != "" {
		attrs = append(attrs, "session", truncated(record.session, 64))
	}
	if record.grant != "" {
		attrs = append(attrs, "grant", record.grant)
	}
	attrs = append(attrs, "ms", time.Since(record.started).Milliseconds())
	if record.upstream.status != 0 {
		attrs = append(attrs, "plex_ms", record.upstream.after.Milliseconds())
	}
	if !upgraded {
		attrs = append(attrs, "bytes", writer.bytes)
	}
	if problem != "" {
		attrs = append(attrs, "error", problem)
	}
	access.Info("request", attrs...)
}

// newAccessLogger writes access lines without the level and message, which
// would be the same on every line.
func newAccessLogger(output io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(output, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) == 0 && (attr.Key == slog.LevelKey || attr.Key == slog.MessageKey) {
				return slog.Attr{}
			}
			return attr
		},
	}))
}

// truncated caps a client-supplied value for the log; slog escapes the rest.
func truncated(value string, limit int) string {
	if len(value) > limit {
		return strings.ToValidUTF8(value[:limit], "") + "…"
	}
	return value
}
