package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// tokenFileName is the file, in -run-dir, that the supervisor keeps current
// with the hashes of Plex's access tokens.
const tokenFileName = "tokens.txt"

// tokenClass is what plexproxy concluded about the credential on a request.
// Only classOwner and classShared appear in a token file.
type tokenClass string

const (
	classOwner     tokenClass = "owner"
	classShared    tokenClass = "shared"
	classNone      tokenClass = "none"      // no token presented
	classUnknown   tokenClass = "unknown"   // a token outside the exported list
	classAmbiguous tokenClass = "ambiguous" // repeated, conflicting or disguised tokens
	classMalformed tokenClass = "malformed" // unparseable query string
)

func (class tokenClass) isAuthorized() bool { return class == classOwner || class == classShared }

type tokenDigest = [sha256.Size]byte

type tokenEntry struct {
	class tokenClass
	user  string
}

type tokenSet map[tokenDigest]tokenEntry

func parseTokens(input io.Reader) (tokenSet, error) {
	tokens := make(tokenSet)
	scanner := bufio.NewScanner(input)
	for number := 1; scanner.Scan(); number++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if (len(fields) != 2 && len(fields) != 3) || !tokenClass(fields[0]).isAuthorized() {
			return nil, fmt.Errorf("invalid token entry on line %d", number)
		}
		class := tokenClass(fields[0])
		var digest tokenDigest
		// Check the length first: hex.Decode writes past a short destination.
		if len(fields[1]) != hex.EncodedLen(len(digest)) {
			return nil, fmt.Errorf("invalid hash on line %d", number)
		}
		if _, err := hex.Decode(digest[:], []byte(fields[1])); err != nil {
			return nil, fmt.Errorf("invalid hash on line %d", number)
		}
		entry := tokenEntry{class: class}
		if len(fields) == 3 {
			name, err := base64.RawURLEncoding.DecodeString(fields[2])
			if err != nil {
				return nil, fmt.Errorf("invalid username encoding on line %d", number)
			}
			entry.user = string(name)
		}
		if previous, exists := tokens[digest]; exists && previous != entry {
			return nil, fmt.Errorf("conflicting token entry on line %d", number)
		}
		tokens[digest] = entry
	}
	return tokens, scanner.Err()
}

type tokenSnapshot struct {
	hashes tokenSet
	info   os.FileInfo
}

type tokenStore struct {
	path    string
	current atomic.Pointer[tokenSnapshot]
}

func readTokenSnapshot(path string) (*tokenSnapshot, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	hashes, err := parseTokens(file)
	if err != nil {
		return nil, err
	}
	return &tokenSnapshot{hashes: hashes, info: info}, nil
}

func openTokenStore(path string) (*tokenStore, error) {
	snapshot, err := readTokenSnapshot(path)
	if err != nil {
		return nil, err
	}
	store := &tokenStore{path: path}
	store.current.Store(snapshot)
	return store, nil
}

func (store *tokenStore) tokens() tokenSet { return store.current.Load().hashes }

// reload publishes an immutable map only after the entire file validates.
// Inode checks detect the supervisor's atomic replacement even at equal size/mtime.
func (store *tokenStore) reload() (bool, error) {
	info, err := os.Stat(store.path)
	if err != nil {
		return false, err
	}
	previous := store.current.Load().info
	if os.SameFile(info, previous) && info.Size() == previous.Size() && info.ModTime().Equal(previous.ModTime()) && info.Mode() == previous.Mode() {
		return false, nil
	}
	next, err := readTokenSnapshot(store.path)
	if err != nil {
		return false, err
	}
	store.current.Store(next)
	return true, nil
}

func (store *tokenStore) watch(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		changed, err := store.reload()
		if err != nil {
			// The error can quote file contents; report only that it happened.
			if !failing {
				logger.Warn("token reload failed; retaining previous set; check file syntax and permissions")
			}
			failing = true
			continue
		}
		failing = false
		if changed {
			tokens := store.tokens()
			logger.Info("tokens reloaded", "count", len(tokens), "token_set", tokenSetReference(tokens))
		}
	}
}
