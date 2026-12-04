package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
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

func readServerToken(path string) (string, error) {
	preferences, err := readPreferences(path)
	if err != nil {
		return "", err
	}
	if preferences.Token == "" {
		return "", errors.New("Preferences.xml must contain a nonempty PlexOnlineToken")
	}
	return preferences.Token, nil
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
		if previous, exists := tokens[digest]; exists && previous != class {
			return nil, errors.New("conflicting access-token roles")
		}
		tokens[digest] = class
	}
	return tokens, nil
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

// replaceFile puts data at path in one step, so a reader sees the previous
// contents or the new ones and never a partial file.
func replaceFile(path string, data []byte, options fileOptions) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("output must be a regular file")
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
	return parseAccessTokens(data)
}

// exportTokens replaces the hash file at destination with what fetch returns.
// On any failure the previous file is left as it was.
func exportTokens(fetch func() (tokenSet, error), destination string, options fileOptions) error {
	hashes, err := fetch()
	if err != nil {
		return err
	}
	if err := writeTokenHashes(destination, hashes, options); err != nil {
		return fmt.Errorf("cannot write token hashes: %w", err)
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
	if info, err := os.Lstat(destination); err == nil && options.matches(info) && info.Size() == int64(len(certificate)) {
		if current, err := os.ReadFile(destination); err == nil && bytes.Equal(current, certificate) {
			return nil
		}
	}
	if err := replaceFile(destination, certificate, options); err != nil {
		return fmt.Errorf("cannot write the certificate: %w", err)
	}
	return nil
}
