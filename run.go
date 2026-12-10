package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// proxyAccount resolves -user into the credential the proxy runs with and the
// ownership of the files written for it: this process's user, the proxy
// user's group, and readable by that group only.
func proxyAccount(name string) (*syscall.Credential, fileOptions, error) {
	if name == "" {
		if os.Geteuid() == 0 {
			return nil, fileOptions{}, errors.New("-user is required when started as root")
		}
		return nil, fileOptions{}, nil
	}
	account, err := user.Lookup(name)
	if err != nil {
		return nil, fileOptions{}, fmt.Errorf("-user: %w", err)
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil {
		return nil, fileOptions{}, fmt.Errorf("-user: %s has no numeric user and group ID", name)
	}
	if uid == 0 && os.Geteuid() == 0 {
		return nil, fileOptions{}, errors.New("-user must name an unprivileged user")
	}
	mode := os.FileMode(0o640)
	credential := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}
	return credential, fileOptions{uid: os.Geteuid(), gid: int(gid), chown: true, mode: &mode}, nil
}

// fetcherCredential is the user the fetcher runs as: the owner of
// Preferences.xml, which is whoever Plex runs as and so can already read the
// server credential. It is nil, keeping the current user, unless this process
// is root and the file belongs to someone else.
func fetcherCredential(preferences string) (*syscall.Credential, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	info, err := os.Stat(preferences)
	if err != nil {
		return nil, errors.New("cannot read Preferences.xml")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid == 0 {
		return nil, nil
	}
	return &syscall.Credential{Uid: owner.Uid, Gid: owner.Gid, Groups: []uint32{owner.Gid}}, nil
}

// fetchTimeout bounds one fetcher run; its own request gives up after 30s.
const fetchTimeout = 45 * time.Second

// cappedBuffer refuses to grow past limit, so a misbehaving fetcher cannot
// make this process hold unbounded output.
type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		return 0, errors.New("too much output")
	}
	return b.buf.Write(p)
}

// runFetcher runs a fetcher process and returns what it printed. The fetcher
// is less trusted than this process: its output is accepted only from a run
// that succeeded, and of its error output only the first line is kept, for
// the log.
func runFetcher(ctx context.Context, newChild func(context.Context) (*exec.Cmd, error)) (*bytes.Buffer, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	child, err := newChild(ctx)
	if err != nil {
		return nil, err
	}
	output, failure := &cappedBuffer{limit: 4 << 20}, &cappedBuffer{limit: 4 << 10}
	child.Stdout, child.Stderr = output, failure
	if err := child.Run(); err != nil {
		reason, _, _ := strings.Cut(strings.TrimSpace(failure.buf.String()), "\n")
		if reason == "" {
			reason = err.Error()
		}
		return nil, errors.New(truncated(reason, 200))
	}
	return &output.buf, nil
}

// fetchFromChild returns the token hashes a fetcher printed, accepted only as
// a complete, valid token list.
func fetchFromChild(ctx context.Context, newChild func(context.Context) (*exec.Cmd, error)) (tokenSet, error) {
	output, err := runFetcher(ctx, newChild)
	if err != nil {
		return nil, fmt.Errorf("token fetcher: %w", err)
	}
	tokens, err := parseTokens(output)
	if err != nil {
		return nil, fmt.Errorf("token fetcher: %w", err)
	}
	return tokens, nil
}

// namesFromChild returns the account names a fetcher printed, in the token
// file's format.
func namesFromChild(ctx context.Context, newChild func(context.Context) (*exec.Cmd, error)) (tokenSet, error) {
	output, err := runFetcher(ctx, newChild)
	if err != nil {
		return nil, err
	}
	return parseTokens(output)
}

// certificateFromChild returns the PEM a fetcher printed, accepted only as a
// private key with its matching certificate.
func certificateFromChild(ctx context.Context, newChild func(context.Context) (*exec.Cmd, error)) ([]byte, error) {
	output, err := runFetcher(ctx, newChild)
	if err != nil {
		return nil, fmt.Errorf("certificate fetcher: %w", err)
	}
	if _, err := tls.X509KeyPair(output.Bytes(), output.Bytes()); err != nil {
		// X509KeyPair errors can include PEM block labels from the fetcher's output.
		return nil, errors.New("certificate fetcher: not a matching key and certificate")
	}
	return output.Bytes(), nil
}

// staleReminder is how often a refresh that keeps failing is reported again.
// Until it recovers, revocations and new clients do not reach the proxy.
const staleReminder = time.Hour

// stopGrace is how long the proxy gets to shut down before it is killed. The
// proxy itself allows open requests five seconds.
const stopGrace = 15 * time.Second

// refreshedFile is a file the supervisor keeps current for the proxy: name
// and kept say what it holds ("token", "list"), and export rewrites it.
type refreshedFile struct {
	name, kept string
	path       string
	export     func(context.Context) error

	failure                string
	failingSince, reported time.Time
}

// refresh runs export. It reports a failure once, then only when the reason
// changes or every staleReminder, so an outage does not add a line every
// interval.
func (f *refreshedFile) refresh(ctx context.Context, logger *slog.Logger) {
	err := f.export(ctx)
	now := time.Now()
	failed := f.name + " refresh failed; keeping the current " + f.kept
	switch {
	case err == nil && f.failure != "":
		logger.Info(f.name + " refresh recovered")
	case err == nil:
	case f.failure == "":
		f.failingSince, f.reported = now, now
		logger.Warn(failed, "error", err)
	case err.Error() != f.failure:
		f.reported = now
		logger.Warn(failed, "error", err)
	case now.Sub(f.reported) >= staleReminder:
		f.reported = now
		logger.Warn(f.name+" refresh still failing; the "+f.kept+" is stale", "error", err, "since", f.failingSince.Format(time.RFC3339))
	}
	if f.failure = ""; err != nil {
		f.failure = err.Error()
	}
}

// supervise refreshes files every interval and runs child until it exits or
// ctx ends. The child is started only once every file exists, since the proxy
// cannot start without them.
func supervise(ctx context.Context, files []*refreshedFile, interval time.Duration, child *exec.Cmd, logger *slog.Logger) error {
	refresh := func(ctx context.Context) {
		for _, file := range files {
			if ctx.Err() != nil {
				return
			}
			file.refresh(ctx, logger)
		}
	}
	ready := func() bool {
		for _, file := range files {
			if _, err := os.Stat(file.path); err != nil {
				return false
			}
		}
		return true
	}
	for refresh(ctx); ; refresh(ctx) {
		if ctx.Err() != nil {
			return nil
		}
		if ready() {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}

	// On Linux the child is told to stop if this process dies, and the kernel
	// ties that to the thread that started it, so keep that thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := child.Start(); err != nil {
		return fmt.Errorf("cannot start the proxy: %w", err)
	}
	refreshCtx, cancelRefresh := context.WithCancel(ctx)
	refreshDone := make(chan struct{})
	go func() {
		defer close(refreshDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-refreshCtx.Done():
				return
			case <-ticker.C:
				refresh(refreshCtx)
			}
		}
	}()
	defer func() {
		cancelRefresh()
		<-refreshDone
	}()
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
