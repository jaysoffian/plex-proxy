package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHelperProcess stands in for the proxy when supervise starts a child.
func TestHelperProcess(t *testing.T) {
	switch os.Getenv("PLEXPROXY_TEST_CHILD") {
	case "exit":
		os.Exit(3)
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
