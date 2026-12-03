package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"syscall"
)

// Short one-way references correlate requests and exported hashes without
// recording a bearer token or its full hash.
func digestReference(digest tokenDigest) string { return hex.EncodeToString(digest[:8]) }

func valueReference(value string) string {
	if value == "" {
		return "none"
	}
	return digestReference(sha256.Sum256([]byte(value)))
}

// singleValue returns a header-or-query value, or "" when it is absent or contested.
func singleValue(r *http.Request, query url.Values, name string) string {
	value, _ := presented(r, query, name)
	return value
}

const maxLoggedPath = 256

// loggedPath returns the request path for the log, never the query string,
// which carries tokens. The length is capped since anyone can send a path.
func loggedPath(path string) string { return truncated(path, maxLoggedPath) }

// failureReason reduces an error to a fixed label; the text itself can quote URLs.
func failureReason(err error) string {
	var networkError net.Error
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &networkError) && networkError.Timeout():
		return "timeout"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection_reset"
	}
	return "other"
}
