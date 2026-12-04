package main

import (
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const accessTokenEndpoint = "https://plex.tv/api/v2/server/access_tokens"

// Errors from reading Preferences.xml and Plex's token list are replaced with
// fixed messages throughout this file: the originals can quote credentials.

func readServerToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("cannot read Preferences.xml")
	}
	var preferences struct {
		XMLName xml.Name `xml:"Preferences"`
		Token   string   `xml:"PlexOnlineToken,attr"`
	}
	if xml.Unmarshal(data, &preferences) != nil || preferences.Token == "" {
		return "", errors.New("Preferences.xml must contain a nonempty PlexOnlineToken")
	}
	return preferences.Token, nil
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
	response, err := client.Do(request)
	if err != nil {
		// HTTP errors can contain the credential-bearing URL. Never expose them.
		return nil, errors.New("server access-token request failed; check network connectivity")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server access-token request failed: HTTP %d", response.StatusCode)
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

func parseAccessTokens(data []byte) (tokenSet, int, int, error) {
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
		return nil, 0, 0, errors.New("unexpected or empty access-token XML")
	}
	tokens := make(tokenSet)
	disabled := 0
	for _, entry := range document.Tokens {
		if entry.Disabled != "" {
			isDisabled, err := tokenBoolean(entry.Disabled)
			if err != nil {
				return nil, 0, 0, err
			}
			if isDisabled {
				disabled++
				continue
			}
		}
		if entry.Value == "" {
			return nil, 0, 0, errors.New("access-token record has no token")
		}
		class := classShared
		if entry.Invited == nil {
			owned, err := tokenBoolean(entry.Owned)
			if err != nil || !owned {
				return nil, 0, 0, errors.New("unrecognized access-token ownership")
			}
			class = classOwner
		}
		digest := sha256.Sum256([]byte(entry.Value))
		if previous, exists := tokens[digest]; exists && previous != class {
			return nil, 0, 0, errors.New("conflicting access-token roles")
		}
		tokens[digest] = class
	}
	return tokens, len(document.Tokens), disabled, nil
}

func formattedTokenHashes(tokens tokenSet) string {
	lines := make([]string, 0, len(tokens))
	for digest, class := range tokens {
		lines = append(lines, fmt.Sprintf("%s %x\n", class, digest))
	}
	slices.Sort(lines)
	return strings.Join(lines, "")
}

func tokenSetReference(tokens tokenSet) string {
	return valueReference(formattedTokenHashes(tokens))
}

// tokenFileOptions sets the token file's ownership and permissions. The zero
// value leaves a file only its creator can read.
type tokenFileOptions struct {
	uid, gid int
	chown    bool
	mode     *os.FileMode
}

func writeTokenHashes(path string, hashes tokenSet, options tokenFileOptions) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("token output must be a regular file")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".plexproxy-tokens-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := io.WriteString(file, formattedTokenHashes(hashes)); err != nil {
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

// fetchTokens reads the server credential and returns the hashes of the
// server's current access tokens from plex.tv.
func fetchTokens(preferences string) (tokenSet, error) {
	serverToken, err := readServerToken(preferences)
	if err != nil {
		return nil, err
	}
	data, err := fetchAccessTokens(&http.Client{Timeout: 30 * time.Second}, accessTokenEndpoint, serverToken)
	if err != nil {
		return nil, err
	}
	hashes, _, _, err := parseAccessTokens(data)
	return hashes, err
}

// exportTokens replaces the hash file at destination with what fetch returns.
// On any failure the previous file is left as it was.
func exportTokens(fetch func() (tokenSet, error), destination string, options tokenFileOptions) error {
	hashes, err := fetch()
	if err != nil {
		return err
	}
	if err := writeTokenHashes(destination, hashes, options); err != nil {
		return fmt.Errorf("cannot write token hashes: %w", err)
	}
	return nil
}
