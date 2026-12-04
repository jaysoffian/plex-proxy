package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHelperProcess stands in for the proxy and the fetcher child processes.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("PLEXPROXY_TEST_CHILD") {
	case "exit":
		os.Exit(3)
	case "fetched":
		fmt.Printf("owner %x\nshared %x\n", sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b")))
		os.Exit(0)
	case "fetch-failed":
		fmt.Fprintln(os.Stderr, "server access-token request failed: HTTP 503\nsecond line")
		os.Exit(1)
	case "fetch-garbage":
		fmt.Println("owner not-a-hash")
		os.Exit(0)
	case "fetch-flood":
		for range 8 << 10 {
			fmt.Printf("owner %x\n", make([]byte, 512))
		}
		os.Exit(0)
	case "fetch-hung":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "serve":
		time.Sleep(time.Minute) // ended by SIGTERM
		os.Exit(4)
	}
}

func helperChild(behaviour string) *exec.Cmd {
	child := exec.Command(os.Args[0], "-test.run=TestHelperProcess")
	child.Env = append(os.Environ(), "PLEXPROXY_TEST_CHILD="+behaviour)
	return child
}

func TestSuperviseStartsTheProxyOnlyOnceTokensExist(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "tokens.txt")
	var exports atomic.Int64
	export := func() error {
		if exports.Add(1) < 3 {
			return errors.New("plex.tv unreachable")
		}
		return os.WriteFile(tokenFile, nil, 0600)
	}
	var logs bytes.Buffer
	err := supervise(t.Context(), export, 10*time.Millisecond, tokenFile, helperChild("exit"), testLogger(&logs))
	if err == nil || !strings.Contains(err.Error(), "the proxy exited") {
		t.Fatalf("a proxy that exits must end run with an error: %v", err)
	}
	// Two failures for the same reason are reported once, then the recovery.
	if exports.Load() < 3 || strings.Count(logs.String(), `msg="token refresh failed; keeping the current list" error="plex.tv unreachable"`) != 1 || strings.Count(logs.String(), `msg="token refresh recovered"`) != 1 {
		t.Fatalf("exports=%d logs=%q", exports.Load(), &logs)
	}
}

func TestSuperviseStopsTheProxyAndKeepsRefreshing(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "tokens.txt")
	var exports atomic.Int64
	export := func() error { exports.Add(1); return os.WriteFile(tokenFile, nil, 0600) }
	ctx, cancel := context.WithCancel(t.Context())
	child := helperChild("serve")
	result := make(chan error, 1)
	go func() {
		result <- supervise(ctx, export, 10*time.Millisecond, tokenFile, child, testLogger(io.Discard))
	}()
	deadline := time.Now().Add(5 * time.Second)
	for exports.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("the token list was not refreshed while the proxy ran")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("a requested stop returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop")
	}
	if child.ProcessState == nil || child.ProcessState.ExitCode() == 4 {
		t.Fatalf("the proxy was not stopped: %v", child.ProcessState)
	}
}

func TestSuperviseStopsBeforeTheProxyStarts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	child := helperChild("exit")
	err := supervise(ctx, func() error { return errors.New("no credential") }, time.Hour, filepath.Join(t.TempDir(), "missing"), child, testLogger(io.Discard))
	if err != nil || child.Process != nil {
		t.Fatalf("err=%v started=%v", err, child.Process != nil)
	}
}

func TestFetcherOutputIsAcceptedOnlyWhenCompleteAndValid(t *testing.T) {
	fetch := func(ctx context.Context, behaviour string) (tokenSet, error) {
		return fetchFromChild(ctx, func(ctx context.Context) (*exec.Cmd, error) {
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=TestHelperProcess")
			child.Env = append(os.Environ(), "PLEXPROXY_TEST_CHILD="+behaviour)
			return child, nil
		})
	}
	tokens, err := fetch(t.Context(), "fetched")
	if err != nil || len(tokens) != 2 || tokens[sha256.Sum256([]byte("a"))] != classOwner || tokens[sha256.Sum256([]byte("b"))] != classShared {
		t.Fatalf("fetched tokens = %v, %v", tokens, err)
	}
	if _, err := fetch(t.Context(), "fetch-failed"); err == nil || err.Error() != "token fetcher: server access-token request failed: HTTP 503" {
		t.Fatalf("failed fetch: %v", err)
	}
	for _, behaviour := range []string{"fetch-garbage", "fetch-flood", "exit"} {
		if tokens, err := fetch(t.Context(), behaviour); err == nil || tokens != nil {
			t.Errorf("%s: tokens=%v err=%v", behaviour, tokens, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := fetch(ctx, "fetch-hung"); err == nil {
		t.Fatal("a fetcher that hangs must fail the refresh")
	}
}

func TestFetcherRunsAsTheOwnerOfPreferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Preferences.xml")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	credential, err := fetcherCredential(path)
	if err != nil || credential != nil {
		t.Fatalf("own file: %v, %v", credential, err)
	}
	if os.Geteuid() != 0 {
		return // only root can change user
	}
	if err := os.Chown(path, 12345, 23456); err != nil {
		t.Fatal(err)
	}
	credential, err = fetcherCredential(path)
	if err != nil || credential == nil || credential.Uid != 12345 || credential.Gid != 23456 || len(credential.Groups) != 1 || credential.Groups[0] != 23456 {
		t.Fatalf("another user's file: %v, %v", credential, err)
	}
	if _, err := fetcherCredential(path + ".missing"); err == nil {
		t.Fatal("missing Preferences.xml was accepted")
	}
}

func TestRootMustNameAnUnprivilegedProxyUser(t *testing.T) {
	if os.Geteuid() != 0 {
		if credential, _, err := proxyAccount(""); err != nil || credential != nil {
			t.Fatalf("unprivileged start without -user: %v, %v", credential, err)
		}
		return
	}
	for _, name := range []string{"", "root"} {
		if _, _, err := proxyAccount(name); err == nil {
			t.Errorf("root was allowed to run the proxy as %q", name)
		}
	}
}
