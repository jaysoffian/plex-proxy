package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

const accessTokenEndpoint = "https://plex.tv/api/v2/server/access_tokens"

// Errors from reading Preferences.xml and Plex's token list are replaced with
// fixed messages throughout this file: the originals can quote credentials.

type plexPreferences struct {
	XMLName             xml.Name `xml:"Preferences"`
	Token               string   `xml:"PlexOnlineToken,attr"`
	Username            string   `xml:"PlexOnlineUsername,attr"`
	MachineID           string   `xml:"ProcessedMachineIdentifier,attr"`
	CertificatePath     string   `xml:"customCertificatePath,attr"`
	CertificatePassword string   `xml:"customCertificateKey,attr"`
}

func readPreferences(path string) (*plexPreferences, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read Preferences.xml")
	}
	var preferences plexPreferences
	if xml.Unmarshal(data, &preferences) != nil {
		return nil, errors.New("cannot parse Preferences.xml")
	}
	return &preferences, nil
}

// readPlexCertificate returns, as PEM, the private key and certificate chain in
// the PKCS #12 file that Preferences.xml tells Plex to serve.
func readPlexCertificate(preferencesPath string) ([]byte, error) {
	preferences, err := readPreferences(preferencesPath)
	if err != nil {
		return nil, err
	}
	if preferences.CertificatePath == "" {
		return nil, errors.New("Preferences.xml has no customCertificatePath; give Plex a custom certificate")
	}
	data, err := os.ReadFile(preferences.CertificatePath)
	if err != nil {
		return nil, errors.New("cannot read Plex's custom certificate file")
	}
	key, leaf, chain, err := pkcs12.DecodeChain(data, preferences.CertificatePassword)
	if err != nil {
		return nil, errors.New("cannot decode Plex's custom certificate file; check customCertificateKey")
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.New("unsupported private key in Plex's custom certificate file")
	}
	output := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey})
	for _, certificate := range append([]*x509.Certificate{leaf}, chain...) {
		output = append(output, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}
	return output, nil
}

func fetchAccessTokens(client *http.Client, endpoint, token string) ([]byte, error) {
	requestURL, err := url.Parse(endpoint)
	if err != nil {
		return nil, errors.New("invalid access-token endpoint")
	}
	query := requestURL.Query()
	query.Set("auth_token", token)
	requestURL.RawQuery = query.Encode()
	request, err := http.NewRequest(http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nil, errors.New("cannot create access-token request")
	}
	request.Header.Set("Accept", "application/xml")
	return fetchPlexXML(client, request, "server access-token")
}

// fetchPlexXML returns the body of a successful plex.tv response. what names
// the request in errors.
func fetchPlexXML(client *http.Client, request *http.Request, what string) ([]byte, error) {
	response, err := client.Do(request)
	if err != nil {
		// HTTP errors can contain the credential-bearing URL. Never expose them.
		return nil, errors.New(what + " request failed; check network connectivity")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s request failed: HTTP %d", what, response.StatusCode)
	}
	const maxResponse = 16 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, errors.New("cannot read access-token response")
	}
	return data, nil
}

func tokenBoolean(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	default:
		return false, errors.New("unrecognized access-token boolean")
	}
}

func parseAccessTokens(data []byte) (tokenSet, error) {
	var document struct {
		XMLName xml.Name `xml:"tokens"`
		Tokens  []struct {
			Value    string    `xml:"token,attr"`
			Owned    string    `xml:"owned,attr"`
			Disabled string    `xml:"tokenDisabled,attr"`
			Invited  *struct{} `xml:"invited"`
		} `xml:"token"`
	}
	if xml.Unmarshal(data, &document) != nil || len(document.Tokens) == 0 {
		return nil, errors.New("unexpected or empty access-token XML")
	}
	tokens := make(tokenSet)
	for _, entry := range document.Tokens {
		if entry.Disabled != "" {
			isDisabled, err := tokenBoolean(entry.Disabled)
			if err != nil {
				return nil, err
			}
			if isDisabled {
				continue
			}
		}
		if entry.Value == "" {
			return nil, errors.New("access-token record has no token")
		}
		class := classShared
		if entry.Invited == nil {
			owned, err := tokenBoolean(entry.Owned)
			if err != nil || !owned {
				return nil, errors.New("unrecognized access-token ownership")
			}
			class = classOwner
		}
		digest := sha256.Sum256([]byte(entry.Value))
		if previous, exists := tokens[digest]; exists && previous.class != class {
			return nil, errors.New("conflicting access-token roles")
		}
		tokens[digest] = tokenEntry{class: class}
	}
	return tokens, nil
}

// formattedTokenHashes is the token file: one line per token, giving its
// role, its hash and, when known, its account name in base64.
func formattedTokenHashes(tokens tokenSet) string { return tokenLines(tokens, true) }

func tokenLines(tokens tokenSet, named bool) string {
	lines := make([]string, 0, len(tokens))
	for digest, entry := range tokens {
		line := fmt.Sprintf("%s %x", entry.class, digest)
		if named && entry.user != "" {
			line += " " + base64.RawURLEncoding.EncodeToString([]byte(entry.user))
		}
		lines = append(lines, line+"\n")
	}
	slices.Sort(lines)
	return strings.Join(lines, "")
}

// tokenSetReference identifies which tokens are accepted and in what role.
// Account names are left out, so it changes only when access does.
func tokenSetReference(tokens tokenSet) string {
	return valueReference(tokenLines(tokens, false))
}

// fileOptions sets the ownership and permissions of a file written for the
// proxy. The zero value leaves a file only its creator can read.
type fileOptions struct {
	uid, gid int
	chown    bool
	mode     *os.FileMode
}

func writeTokenHashes(path string, hashes tokenSet, options fileOptions) error {
	return replaceFile(path, []byte(formattedTokenHashes(hashes)), options)
}

// replaceFile skips matching files and atomically replaces changed ones.
func replaceFile(path string, data []byte, options fileOptions) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("output must be a regular file")
		}
		if options.matches(info) && info.Size() == int64(len(data)) {
			if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, data) {
				return nil
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".plexproxy-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if options.chown {
		if err := file.Chown(options.uid, options.gid); err != nil {
			return fmt.Errorf("set owner: %w", err)
		}
	}
	if options.mode != nil {
		if err := file.Chmod(*options.mode); err != nil {
			return fmt.Errorf("set permissions: %w", err)
		}
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// maxUserName caps an account name kept for the access log.
const maxUserName = 128

func readServerPreferences(path string) (*plexPreferences, error) {
	preferences, err := readPreferences(path)
	if err != nil {
		return nil, err
	}
	if preferences.Token == "" {
		return nil, errors.New("Preferences.xml must contain a nonempty PlexOnlineToken")
	}
	return preferences, nil
}

// fetchTokens reads the server credential and returns the hashes of the
// server's current access tokens from plex.tv. The owner's tokens are
// labelled with the account name in Preferences.xml.
func fetchTokens(preferences string) (tokenSet, error) {
	prefs, err := readServerPreferences(preferences)
	if err != nil {
		return nil, err
	}
	data, err := fetchAccessTokens(&http.Client{Timeout: 30 * time.Second}, accessTokenEndpoint, prefs.Token)
	if err != nil {
		return nil, err
	}
	tokens, err := parseAccessTokens(data)
	if err != nil {
		return nil, err
	}
	for digest, entry := range tokens {
		if entry.class == classOwner {
			entry.user = truncated(prefs.Username, maxUserName)
			tokens[digest] = entry
		}
	}
	return tokens, nil
}

// fetchSharedNames returns the account name behind each shared token, from
// the server's sharing list on plex.tv.
func fetchSharedNames(preferences string) (tokenSet, error) {
	prefs, err := readServerPreferences(preferences)
	if err != nil {
		return nil, err
	}
	if prefs.MachineID == "" {
		return nil, errors.New("Preferences.xml has no ProcessedMachineIdentifier")
	}
	endpoint := "https://plex.tv/api/servers/" + url.PathEscape(prefs.MachineID) + "/shared_servers"
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("cannot create sharing-list request")
	}
	request.Header.Set("X-Plex-Token", prefs.Token)
	request.Header.Set("Accept", "application/xml")
	client := &http.Client{
		Timeout: 30 * time.Second,
		// A redirect would carry the server credential to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	data, err := fetchPlexXML(client, request, "sharing-list")
	if err != nil {
		return nil, err
	}
	return parseSharedNames(data)
}

// parseSharedNames reads the sharing list. An account without a username,
// such as a managed user, is named by its numeric ID.
func parseSharedNames(data []byte) (tokenSet, error) {
	var shares struct {
		XMLName xml.Name `xml:"MediaContainer"`
		Servers []struct {
			Token    string `xml:"accessToken,attr"`
			Username string `xml:"username,attr"`
			UserID   string `xml:"userID,attr"`
		} `xml:"SharedServer"`
	}
	if xml.Unmarshal(data, &shares) != nil {
		return nil, errors.New("unexpected sharing-list XML")
	}
	names := make(tokenSet)
	for _, share := range shares.Servers {
		name := share.Username
		if name == "" && share.UserID != "" {
			name = "id:" + share.UserID
		}
		if share.Token == "" || name == "" {
			continue
		}
		names[sha256.Sum256([]byte(share.Token))] = tokenEntry{class: classShared, user: truncated(name, maxUserName)}
	}
	return names, nil
}

// nameRefresh is how often the account names of shared tokens are looked up
// again. Names rarely change; a token the last lookup did not cover is looked
// up without waiting.
const nameRefresh = time.Hour

// sharedNames labels shared tokens with account names for the access log. The
// names already in the token file are carried over, so plex.tv is asked only
// for a new token or every nameRefresh, and a failed lookup loses no names.
type sharedNames struct {
	lookup func(context.Context) (tokenSet, error)
	logger *slog.Logger

	checked time.Time            // the last successful lookup
	covered map[tokenDigest]bool // the shared tokens it was made for
	failing bool
}

// carry copies the names known for shared tokens from the previous list.
func (names *sharedNames) carry(tokens, previous tokenSet) {
	for digest, entry := range tokens {
		if known := previous[digest]; entry.class == classShared && known.class == classShared {
			entry.user = known.user
			tokens[digest] = entry
		}
	}
}

// refresh looks the names up if a lookup is due, and reports whether it
// changed any in tokens. A failure is logged once, until a lookup succeeds.
func (names *sharedNames) refresh(ctx context.Context, tokens tokenSet) bool {
	hasShared, due := false, time.Since(names.checked) >= nameRefresh
	for digest, entry := range tokens {
		if entry.class == classShared {
			hasShared = true
			due = due || !names.covered[digest]
		}
	}
	if !hasShared || !due {
		return false
	}
	found, err := names.lookup(ctx)
	if err != nil {
		if ctx.Err() == nil && !names.failing {
			names.failing = true
			names.logger.Warn("account-name lookup failed; keeping the names already known", "error", err)
		}
		return false
	}
	if names.failing {
		names.failing = false
		names.logger.Info("account-name lookup recovered")
	}
	names.checked, names.covered = time.Now(), make(map[tokenDigest]bool)
	changed := false
	for digest, entry := range tokens {
		if entry.class != classShared {
			continue
		}
		names.covered[digest] = true
		// The lookup comes from the fetcher, so cap what it supplied.
		if name := truncated(found[digest].user, maxUserName); name != "" && name != entry.user {
			entry.user, changed = name, true
			tokens[digest] = entry
		}
	}
	return changed
}

// exportTokens updates the hash file if its contents or permissions changed.
// On any failure the previous file is left as it was. The list is written
// before any name lookup, so a slow lookup cannot delay a revocation.
func exportTokens(ctx context.Context, fetch func() (tokenSet, error), names *sharedNames, destination string, options fileOptions) error {
	hashes, err := fetch()
	if err != nil {
		return err
	}
	if names != nil {
		if previous, err := readTokenSnapshot(destination); err == nil {
			names.carry(hashes, previous.hashes)
		}
	}
	write := func() error {
		if err := writeTokenHashes(destination, hashes, options); err != nil {
			return fmt.Errorf("cannot write token hashes: %w", err)
		}
		return nil
	}
	if err := write(); err != nil {
		return err
	}
	if names != nil && names.refresh(ctx, hashes) {
		return write()
	}
	return nil
}

func (options fileOptions) matches(info os.FileInfo) bool {
	mode := os.FileMode(0600)
	if options.mode != nil {
		mode = *options.mode
	}
	if info.Mode() != mode {
		return false
	}
	stat := info.Sys().(*syscall.Stat_t)
	if options.chown {
		return int(stat.Uid) == options.uid && int(stat.Gid) == options.gid
	}
	return int(stat.Uid) == os.Geteuid()
}

// exportCertificate replaces the PEM if its contents or permissions changed.
func exportCertificate(fetch func() ([]byte, error), destination string, options fileOptions) error {
	certificate, err := fetch()
	if err != nil {
		return err
	}
	if err := replaceFile(destination, certificate, options); err != nil {
		return fmt.Errorf("cannot write the certificate: %w", err)
	}
	return nil
}
