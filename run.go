package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// proxyAccount resolves -user into the credential the proxy runs with and the
// token file's ownership: this process's user, the proxy user's group, and
// readable by that group only.
func proxyAccount(name string) (*syscall.Credential, tokenFileOptions, error) {
	if name == "" {
		return nil, tokenFileOptions{}, nil
	}
	account, err := user.Lookup(name)
	if err != nil {
		return nil, tokenFileOptions{}, fmt.Errorf("-user: %w", err)
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil {
		return nil, tokenFileOptions{}, fmt.Errorf("-user: %s has no numeric user and group ID", name)
	}
	mode := os.FileMode(0o640)
	credential := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}
	return credential, tokenFileOptions{uid: os.Geteuid(), gid: int(gid), chown: true, mode: &mode}, nil
}

// staleReminder is how often a refresh that keeps failing is reported again.
// Until it recovers, revocations and new clients do not reach the proxy.
const staleReminder = time.Hour

// stopGrace is how long the proxy gets to shut down before it is killed. The
// proxy itself allows open requests five seconds.
const stopGrace = 15 * time.Second

// supervise refreshes the token file every interval and runs child until it
// exits or ctx ends. The child is started only once a token file exists,
// since the proxy cannot start without one.
func supervise(ctx context.Context, export func() error, interval time.Duration, tokenFile string, child *exec.Cmd, logger *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Report a failure once, then only when the reason changes or every
	// staleReminder, so an outage does not add a line every interval.
	failure := ""
	var failingSince, reported time.Time
	refresh := func() {
		err := export()
		now := time.Now()
		switch {
		case err == nil && failure != "":
			logger.Info("token refresh recovered")
		case err == nil:
		case failure == "":
			failingSince, reported = now, now
			logger.Warn("token refresh failed; keeping the current list", "error", err)
		case err.Error() != failure:
			reported = now
			logger.Warn("token refresh failed; keeping the current list", "error", err)
		case now.Sub(reported) >= staleReminder:
			reported = now
			logger.Warn("token refresh still failing; the list is stale", "error", err, "since", failingSince.Format(time.RFC3339))
		}
		if failure = ""; err != nil {
			failure = err.Error()
		}
	}
	for refresh(); ; refresh() {
		if _, err := os.Stat(tokenFile); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()

	// On Linux the child is told to stop if this process dies, and the kernel
	// ties that to the thread that started it, so keep that thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := child.Start(); err != nil {
		return fmt.Errorf("cannot start the proxy: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()
	select {
	case err := <-exited:
		if err == nil {
			return errors.New("the proxy exited")
		}
		return fmt.Errorf("the proxy exited: %w", err)
	case <-ctx.Done():
	}
	child.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(stopGrace):
		child.Process.Kill()
		<-exited
	}
	return nil
}
