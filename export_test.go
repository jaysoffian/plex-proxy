package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func TestParseServerAccessTokens(t *testing.T) {
	var xml strings.Builder
	xml.WriteString("<tokens>")
	for i := range 15 {
		fmt.Fprintf(&xml, `<token token="owner-%d" type="device" owned="1" tokenDisabled="0" device="Plex Web" createdAt="1"/>`, i)
	}
	for i := range 6 {
		fmt.Fprintf(&xml, `<token token="shared-%d" type="server" owned="0" createdAt="1"><invited id="1"/><sections><section key="1"/></sections></token>`, i)
	}
	xml.WriteString("</tokens>")
	hashes, err := parseAccessTokens([]byte(xml.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != 21 {
		t.Fatalf("hashes=%d", len(hashes))
	}
	for i := range 15 {
		if hashes[sha256.Sum256([]byte(fmt.Sprintf("owner-%d", i)))].class != "owner" {
			t.Errorf("missing owner %d", i)
		}
	}
	for i := range 6 {
		if hashes[sha256.Sum256([]byte(fmt.Sprintf("shared-%d", i)))].class != "shared" {
			t.Errorf("missing shared user %d", i)
		}
	}
}

func TestDisabledAndDuplicateAccessTokens(t *testing.T) {
	data := []byte(`<tokens>
        <token token="browser" owned="true" tokenDisabled="false"/>
        <token token="browser" owned="1"/>
        <token token="revoked" owned="1" tokenDisabled="true"/>
        <token token="disabled" owned="1" tokenDisabled="1"/>
    </tokens>`)
	hashes, err := parseAccessTokens(data)
	if err != nil || len(hashes) != 1 {
		t.Fatalf("hashes=%v err=%v", hashes, err)
	}
	if hashes[sha256.Sum256([]byte("browser"))].class != "owner" {
		t.Fatal("missing enabled browser token")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func mockAccessTokens(t *testing.T, data string, status int) {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "plex.tv" || request.URL.Path != "/api/v2/server/access_tokens" || request.URL.Query().Get("auth_token") != "server-secret" {
			t.Error("incorrect server access-token request")
		}
		if request.Header.Get("Accept") != "application/xml" {
			t.Error("missing XML request header")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = original })
}

func testPreferences(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Preferences.xml")
	if err := os.WriteFile(path, []byte(`<Preferences PlexOnlineToken="server-secret"/>`), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// exportDirectly exports with the fetch done in this process, where
// mockAccessTokens can stand in for plex.tv.
func exportDirectly(t *testing.T, destination string, options fileOptions) error {
	t.Helper()
	preferences := testPreferences(t)
	return exportTokens(t.Context(), func() (tokenSet, error) { return fetchTokens(preferences) }, nil, destination, options)
}

func TestExportTokens(t *testing.T) {
	mockAccessTokens(t, `<tokens><token token="browser-secret" owned="1"/><token token="family-secret" owned="0"><invited id="1"/></token></tokens>`, 200)
	outputPath := filepath.Join(t.TempDir(), "tokens.txt")
	if err := exportDirectly(t, outputPath, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := readTokenSnapshot(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	hashes := snapshot.hashes
	if len(hashes) != 2 || hashes[sha256.Sum256([]byte("browser-secret"))].class != "owner" || hashes[sha256.Sum256([]byte("family-secret"))].class != "shared" {
		t.Fatal("exported hashes cannot be classified correctly by the proxy")
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"server-secret", "browser-secret", "family-secret"} {
		if strings.Contains(string(data), secret) {
			t.Error("export exposed a raw credential")
		}
	}
	info, err := os.Stat(outputPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("unexpected file permissions: %v, %v", info, err)
	}
	store, err := openTokenStore(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := exportDirectly(t, outputPath, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	if changed, err := store.reload(); err != nil || changed {
		t.Fatalf("identical export triggered reload: changed=%t err=%v", changed, err)
	}
	// With an owner and mode, as -user sets them.
	mode := os.FileMode(0640)
	if err := exportDirectly(t, outputPath, fileOptions{uid: os.Geteuid(), gid: os.Getegid(), chown: true, mode: &mode}); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(outputPath)
	stat := info.Sys().(*syscall.Stat_t)
	if err != nil || info.Mode().Perm() != 0640 || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != os.Getegid() {
		t.Fatalf("unexpected output metadata: mode=%o uid=%d gid=%d", info.Mode().Perm(), stat.Uid, stat.Gid)
	}
}

func TestExportAllClientTokensDisabled(t *testing.T) {
	store := testTokenStore(t)
	grants := newSessionGrants()
	token := sha256.Sum256([]byte("owner-secret"))
	finish, ok := grants.reserve(testSession, token, "peer", "video")
	if !ok {
		t.Fatal("could not reserve playback grant")
	}
	finish(true)
	if !grants.allows(testSession, "peer", "video", store.tokens()) {
		t.Fatal("expected active playback grant")
	}

	mockAccessTokens(t, `<tokens><token token="owner-secret" owned="1" tokenDisabled="1"/><token token="shared-secret" tokenDisabled="true"/></tokens>`, http.StatusOK)
	if err := exportDirectly(t, store.path, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	if changed, err := store.reload(); !changed || err != nil {
		t.Fatalf("reload changed=%t err=%v", changed, err)
	}
	if len(store.tokens()) != 0 {
		t.Fatal("disabled client tokens still cached")
	}
	if _, reason := grants.authorize(testSession, "peer", "video", store.tokens()); reason != "grant_token_revoked" {
		t.Fatalf("grant denial = %q", reason)
	}
}

func TestInvalidExportPreservesExistingFile(t *testing.T) {
	for _, data := range []string{
		`not XML`,
		`<tokens/>`,
		`<MediaContainer><Device token="secret"/></MediaContainer>`,
		`<tokens><token owned="1"/></tokens>`,
		`<tokens><token token="secret"/></tokens>`,
		`<tokens><token token="secret" owned="0"/></tokens>`,
		`<tokens><token token="secret" owned="1" tokenDisabled="maybe"/></tokens>`,
		`<tokens><token token="secret" owned="1"/><token token="secret"><invited/></token></tokens>`,
	} {
		t.Run(data, func(t *testing.T) {
			mockAccessTokens(t, data, 200)
			path := filepath.Join(t.TempDir(), "tokens.txt")
			if err := os.WriteFile(path, []byte("previous hashes\n"), 0600); err != nil {
				t.Fatal(err)
			}
			err := exportDirectly(t, path, fileOptions{})
			if err == nil {
				t.Fatal("expected export to fail")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatal("error exposed a credential")
			}
			contents, readErr := os.ReadFile(path)
			if readErr != nil || string(contents) != "previous hashes\n" {
				t.Fatalf("previous file changed: %q, %v", contents, readErr)
			}
		})
	}
}

func TestFetchErrorsHideCredentialURLs(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("https://example/?auth_token=server-secret")
	})}
	_, err := fetchAccessTokens(client, accessTokenEndpoint, "server-secret")
	if err == nil || strings.Contains(err.Error(), "server-secret") {
		t.Fatalf("unsafe request error: %v", err)
	}
	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader("server-secret"))}, nil
	})
	_, err = fetchAccessTokens(client, accessTokenEndpoint, "server-secret")
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "server-secret") {
		t.Fatalf("unsafe HTTP status error: %v", err)
	}
}

func TestReadPlexCertificate(t *testing.T) {
	key, certificate := testCertificate(t)
	_, issuer := testCertificate(t)
	directory := t.TempDir()
	preferences := func(attributes string) string {
		path := filepath.Join(directory, "Preferences.xml")
		if err := os.WriteFile(path, []byte(`<Preferences PlexOnlineToken="server-secret" `+attributes+`/>`), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// What OpenSSL 3 writes by default, and what OpenSSL 1 did.
	for name, encoder := range map[string]*pkcs12.Encoder{"modern": pkcs12.Modern, "legacy": pkcs12.LegacyRC2} {
		pfx, err := encoder.Encode(key, certificate, []*x509.Certificate{issuer}, "pfx-secret")
		if err != nil {
			t.Fatal(err)
		}
		pfxPath := filepath.Join(directory, name+".pfx")
		if err := os.WriteFile(pfxPath, pfx, 0600); err != nil {
			t.Fatal(err)
		}
		output, err := readPlexCertificate(preferences(`customCertificatePath="` + pfxPath + `" customCertificateKey="pfx-secret"`))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pair, err := tls.X509KeyPair(output, output)
		if err != nil || len(pair.Certificate) != 2 || !bytes.Equal(pair.Certificate[0], certificate.Raw) || !bytes.Equal(pair.Certificate[1], issuer.Raw) {
			t.Fatalf("%s: chain of %d, %v", name, len(pair.Certificate), err)
		}
		again, err := readPlexCertificate(preferences(`customCertificatePath="` + pfxPath + `" customCertificateKey="pfx-secret"`))
		if err != nil || !bytes.Equal(again, output) {
			t.Fatalf("%s: the same file decoded differently: %v", name, err)
		}
		_, err = readPlexCertificate(preferences(`customCertificatePath="` + pfxPath + `" customCertificateKey="wrong-secret"`))
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%s: wrong password: %v", name, err)
		}
	}
	for _, attributes := range []string{``, `customCertificatePath="` + filepath.Join(directory, "missing.pfx") + `"`} {
		if _, err := readPlexCertificate(preferences(attributes)); err == nil {
			t.Errorf("%q: expected an error", attributes)
		}
	}
}

func TestExportCertificateRewritesOnlyOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), certificateFileName)
	current := testCertificatePEM(t)
	export := func() error {
		return exportCertificate(func() ([]byte, error) { return current, nil }, path, fileOptions{})
	}
	if err := export(); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(path)
	if err != nil || first.Mode().Perm() != 0600 {
		t.Fatalf("unexpected file: %v, %v", first, err)
	}
	stat := first.Sys().(*syscall.Stat_t)
	owner := fileOptions{uid: int(stat.Uid), gid: int(stat.Gid), chown: true}
	if !owner.matches(first) {
		t.Fatal("expected matching ownership")
	}
	owner.gid++
	if owner.matches(first) {
		t.Fatal("accepted the wrong group")
	}
	owner.gid--
	owner.uid++
	if owner.matches(first) {
		t.Fatal("accepted the wrong owner")
	}
	if err := export(); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.Stat(path); !os.SameFile(first, again) {
		t.Fatal("an unchanged certificate was rewritten")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := export(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode() != 0600 {
		t.Fatalf("certificate permissions were not restored: %v, %v", info, err)
	}
	current = testCertificatePEM(t)
	if err := export(); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); !bytes.Equal(data, current) {
		t.Fatal("a renewed certificate was not written")
	}
	failing := func() ([]byte, error) { return nil, errors.New("no certificate") }
	if err := exportCertificate(failing, path, fileOptions{}); err == nil {
		t.Fatal("expected export to fail")
	}
	if data, _ := os.ReadFile(path); !bytes.Equal(data, current) {
		t.Fatal("a failed export changed the file")
	}
	target := path + ".target"
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := export(); err == nil {
		t.Fatal("accepted a symlink to an identical certificate")
	}
}

func TestAccountAndDeviceInAccessLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Preferences.xml")
	if err := os.WriteFile(path, []byte(`<Preferences PlexOnlineToken="server-key" PlexOnlineUsername="owner-name" ProcessedMachineIdentifier="server-id"/>`), 0600); err != nil {
		t.Fatal(err)
	}
	orig := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = orig })
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Path {
		case "/api/v2/server/access_tokens":
			body = `<tokens><token token="a" owned="1"/><token token="b"><invited/></token><token token="d"><invited/></token></tokens>`
		case "/api/servers/server-id/shared_servers":
			if r.Header.Get("X-Plex-Token") != "server-key" {
				t.Fatal("missing server credential")
			}
			body = `<MediaContainer><SharedServer accessToken="b" username="shared name" userID="7"/><SharedServer accessToken="c" username="removed"/><SharedServer accessToken="d" username="" userID="42"/></MediaContainer>`
		default:
			t.Fatalf("unexpected endpoint %s", r.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	destination := filepath.Join(t.TempDir(), "tokens.txt")
	names := &sharedNames{logger: slog.New(slog.DiscardHandler), lookup: func(context.Context) (tokenSet, error) {
		// As the supervisor receives them: through the fetcher's output.
		found, err := fetchSharedNames(path)
		if err != nil {
			return nil, err
		}
		return parseTokens(strings.NewReader(formattedTokenHashes(found)))
	}}
	if err := exportTokens(t.Context(), func() (tokenSet, error) { return fetchTokens(path) }, names, destination, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := readTokenSnapshot(destination)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ key, role, user string }{{"a", "owner", "owner-name"}, {"b", "shared", "shared name"}, {"c", "unknown", ""}, {"d", "shared", "id:42"}} {
		r, _ := http.NewRequest("GET", "http://example/?X-Plex-Device-Name=Living+Room", nil)
		r.Header.Set(tokenName, tc.key)
		r.Header.Set("X-Plex-Username", "untrusted")
		line := accessLine(r, snapshot.hashes, func(http.ResponseWriter, *http.Request) {})
		if !strings.Contains(line, " token="+tc.role+" ") || !strings.Contains(line, ` device="Living Room" `) {
			t.Fatal(line)
		}
		if tc.user == "" {
			if strings.Contains(line, " user=") {
				t.Fatal(line)
			}
		} else if !strings.Contains(line, " user="+tc.user+" ") && !strings.Contains(line, fmt.Sprintf(" user=%q ", tc.user)) {
			t.Fatal(line)
		}
	}
}

func TestSharedNamesAreCachedInTheTokenFile(t *testing.T) {
	digest := func(token string) tokenDigest { return sha256.Sum256([]byte(token)) }
	list := tokenSet{digest("owner"): {class: classOwner, user: "me"}, digest("one"): {class: classShared}}
	fetch := func() (tokenSet, error) { return maps.Clone(list), nil }
	found := tokenSet{digest("one"): {class: classShared, user: "first"}}
	var lookups int
	var failure error
	var log bytes.Buffer
	names := &sharedNames{logger: slog.New(slog.NewTextHandler(&log, nil)), lookup: func(context.Context) (tokenSet, error) {
		lookups++
		return found, failure
	}}
	destination := filepath.Join(t.TempDir(), "tokens.txt")
	export := func(wantLookups int, want map[string]string) {
		t.Helper()
		if err := exportTokens(t.Context(), fetch, names, destination, fileOptions{}); err != nil {
			t.Fatal(err)
		}
		snapshot, err := readTokenSnapshot(destination)
		if err != nil {
			t.Fatal(err)
		}
		if lookups != wantLookups || len(snapshot.hashes) != len(want) {
			t.Fatalf("lookups=%d, want %d; tokens=%d, want %d", lookups, wantLookups, len(snapshot.hashes), len(want))
		}
		for token, user := range want {
			if got := snapshot.hashes[digest(token)].user; got != user {
				t.Fatalf("%s: user=%q, want %q", token, got, user)
			}
		}
	}
	export(1, map[string]string{"owner": "me", "one": "first"})
	// Nothing new: the names come from the file, not from plex.tv.
	export(1, map[string]string{"owner": "me", "one": "first"})

	// A new token is looked up at once. While that fails, known names stay
	// and the failure is logged once.
	list[digest("two")] = tokenEntry{class: classShared}
	failure = errors.New("sharing-list request failed: HTTP 503")
	export(2, map[string]string{"owner": "me", "one": "first", "two": ""})
	export(3, map[string]string{"owner": "me", "one": "first", "two": ""})
	if strings.Count(log.String(), "lookup failed") != 1 {
		t.Fatalf("log: %s", log.String())
	}
	failure, found = nil, tokenSet{digest("one"): {class: classShared, user: "renamed"}}
	export(4, map[string]string{"owner": "me", "one": "renamed", "two": ""})
	if !strings.Contains(log.String(), "recovered") {
		t.Fatalf("log: %s", log.String())
	}
	// A token the sharing list does not name is not asked about again.
	export(4, map[string]string{"owner": "me", "one": "renamed", "two": ""})

	// A new supervisor starts from the file, and a failed first lookup
	// keeps its names. A revoked token goes regardless.
	delete(list, digest("two"))
	failure = errors.New("sharing-list request failed: HTTP 503")
	names = &sharedNames{logger: names.logger, lookup: names.lookup}
	export(5, map[string]string{"owner": "me", "one": "renamed"})

	// The periodic lookup picks up a rename.
	failure, found = nil, tokenSet{digest("one"): {class: classShared, user: "again"}}
	export(6, map[string]string{"owner": "me", "one": "again"})
	export(6, map[string]string{"owner": "me", "one": "again"})
	names.checked = time.Now().Add(-nameRefresh)
	found = tokenSet{digest("one"): {class: classShared, user: "later"}}
	export(7, map[string]string{"owner": "me", "one": "later"})

	if a, b := tokenSetReference(tokenSet{digest("one"): {class: classShared}}), tokenSetReference(tokenSet{digest("one"): {class: classShared, user: "x"}}); a != b {
		t.Fatal("a name changed the token-set reference")
	}
}
