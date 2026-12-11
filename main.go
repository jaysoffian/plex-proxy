package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"
)

// errUsage marks a command-line mistake that has already been explained.
var errUsage = errors.New("invalid usage")

func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" {
		return "(devel)"
	}
	return info.Main.Version
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	err := start(ctx, args, stdout, stderr)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	}
	fmt.Fprintln(stderr, err)
	return 1
}

const (
	// refreshInterval is how often the token list is fetched from plex.tv,
	// and so how long a new device waits and a revoked token keeps working.
	refreshInterval = time.Minute
	// plexHeaderTimeout bounds the wait for Plex's response headers. It is
	// generous because starting a transcode is slow.
	plexHeaderTimeout = 2 * time.Minute
)

type proxyOptions struct {
	logOnly       bool
	listen        string
	upstream      *url.URL
	tokenFile     string
	certificate   string
	logDir        string
	headerTimeout time.Duration
}

func parseUpstream(value string) (*url.URL, error) {
	target, err := url.Parse(value)
	if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil || target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return nil, errors.New("invalid upstream URL")
	}
	return target, nil
}

// plexproxy runs as three processes with the same options, so that Plex's
// server credential is held only by an unprivileged process apart from the
// internet-facing one. The process that was started supervises: it writes the
// token file, the certificate file and the logs. It starts the proxy
// (workerVariable) and, once a minute, short-lived fetchers (fetcherVariable),
// which read Preferences.xml: one asks plex.tv for the token list with the
// server credential, the other decodes Plex's custom certificate. A third,
// run only when a shared token is new or once an hour, asks plex.tv for the
// account names of shared tokens. Started as
// root, the proxy runs as -user and the fetchers as the owner of
// Preferences.xml.
const (
	workerVariable  = "PLEXPROXY_WORKER"
	fetcherVariable = "PLEXPROXY_FETCHER"

	fetcherTokens      = "tokens"
	fetcherNames       = "names"
	fetcherCertificate = "certificate"
)

func start(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var options proxyOptions
	flags := flag.NewFlagSet("plexproxy", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s [options]\n\nOptions:\n", os.Args[0])
		flags.PrintDefaults()
	}
	flags.StringVar(&options.listen, "listen", ":32443", "TLS listen address")
	flags.StringVar(&options.logDir, "log-dir", "", "Log directory (default stderr)")
	flags.BoolVar(&options.logOnly, "log-only", false, "Forward requests without access checks")
	preferences := flags.String("preferences", "Preferences.xml", "Path to Plex Preferences.xml file")
	runDir := flags.String("run-dir", ".", "Run directory")
	upstream := flags.String("upstream", "http://127.0.0.1:32400", "Plex Media Server URL")
	account := flags.String("user", "", "Proxy process user; required when started as root")
	version := flags.Bool("version", false, "Print the build version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "plexproxy accepts options only")
		flags.Usage()
		return errUsage
	}
	if *version {
		_, err := fmt.Fprintln(stdout, "plexproxy", buildVersion())
		return err
	}
	options.headerTimeout = plexHeaderTimeout
	var err error
	if options.upstream, err = parseUpstream(*upstream); err != nil {
		return err
	}
	options.tokenFile = filepath.Join(*runDir, tokenFileName)
	options.certificate = filepath.Join(*runDir, certificateFileName)
	switch os.Getenv(fetcherVariable) {
	case fetcherTokens:
		tokens, err := fetchTokens(*preferences)
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, formattedTokenHashes(tokens))
		return err
	case fetcherNames:
		names, err := fetchSharedNames(*preferences)
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, formattedTokenHashes(names))
		return err
	case fetcherCertificate:
		certificate, err := readPlexCertificate(*preferences)
		if err != nil {
			return err
		}
		_, err = stdout.Write(certificate)
		return err
	case "":
		// Continue with worker or supervisor startup.
	default:
		return fmt.Errorf("invalid %s: expected %q, %q or %q", fetcherVariable, fetcherTokens, fetcherNames, fetcherCertificate)
	}
	if os.Getenv(workerVariable) != "" {
		return serveProxy(ctx, options, newAccessLogger(stdout), slog.New(slog.NewTextHandler(stderr, nil)))
	}
	credential, fileOptions, err := proxyAccount(*account)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	worker := exec.Command(executable, args...)
	worker.Env = append(os.Environ(), workerVariable+"=1")
	accessOutput, errorOutput := stderr, stderr
	if options.logDir != "" {
		accessFile, err := openRotatingLog(filepath.Join(options.logDir, "access.log"), 10<<20, 3)
		if err != nil {
			return err
		}
		defer accessFile.Close()
		errorFile, err := openRotatingLog(filepath.Join(options.logDir, "error.log"), 10<<20, 3)
		if err != nil {
			return err
		}
		defer errorFile.Close()
		accessOutput, errorOutput = accessFile, errorFile
	}
	worker.Stdout, worker.Stderr = accessOutput, errorOutput
	worker.SysProcAttr = childAttributes(credential)
	logger := slog.New(slog.NewTextHandler(errorOutput, nil))
	logger.Info("starting plexproxy", "version", buildVersion())
	fetcher := func(what string) func(context.Context) (*exec.Cmd, error) {
		return func(ctx context.Context) (*exec.Cmd, error) {
			owner, err := fetcherCredential(*preferences)
			if err != nil {
				return nil, err
			}
			fetcher := exec.CommandContext(ctx, executable, args...)
			fetcher.Env = append(os.Environ(), fetcherVariable+"="+what)
			fetcher.SysProcAttr = &syscall.SysProcAttr{Credential: owner}
			return fetcher, nil
		}
	}
	names := &sharedNames{logger: logger, lookup: func(ctx context.Context) (tokenSet, error) {
		return namesFromChild(ctx, fetcher(fetcherNames))
	}}
	files := []*refreshedFile{
		{name: "token", kept: "list", path: options.tokenFile, export: func(ctx context.Context) error {
			fetch := func() (tokenSet, error) { return fetchFromChild(ctx, fetcher(fetcherTokens)) }
			return exportTokens(ctx, fetch, names, options.tokenFile, fileOptions)
		}},
		{name: "certificate", kept: "certificate", path: options.certificate, export: func(ctx context.Context) error {
			fetch := func() ([]byte, error) { return certificateFromChild(ctx, fetcher(fetcherCertificate)) }
			return exportCertificate(fetch, options.certificate, fileOptions)
		}},
	}
	err = supervise(ctx, files, refreshInterval, worker, logger)
	if err != nil && options.logDir != "" {
		logger.Error("stopped", "error", err)
	}
	return err
}

// serveProxy runs the proxy until ctx ends. access receives one line per
// request; logger receives everything else.
func serveProxy(ctx context.Context, options proxyOptions, access, logger *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tokens, err := openTokenStore(options.tokenFile)
	if err != nil {
		return err
	}
	go tokens.watch(ctx, time.Second, logger)

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	check := func() (*cachedIdentity, error) { return checkUpstream(client, options.upstream, !options.logOnly) }
	identity, err := waitForUpstream(ctx, check, 5*time.Second, logger)
	if ctx.Err() != nil {
		return nil // asked to stop while still waiting for Plex
	}
	if err != nil {
		return err
	}
	handler := newProxy(options.upstream, options.headerTimeout, logger)
	if !options.logOnly {
		handler = newAccessGate(handler, tokens, identity)
	}

	certificate, err := loadCertificate(options.certificate, logger)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           withAccessLog(handler, tokens.tokens, access),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certificate.get},
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	listener, err := net.Listen("tcp", options.listen)
	if err != nil {
		return err
	}
	mode := "enforcing"
	if options.logOnly {
		mode = "log only: every request is forwarded"
	}
	logger.Info("listening", "mode", mode, "address", options.listen, "tokens", len(tokens.tokens()), "token_set", tokenSetReference(tokens.tokens()))

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		// Streams and WebSockets can run for hours; give short requests a
		// moment to finish, then close whatever remains.
		grace, release := context.WithTimeout(context.Background(), 5*time.Second)
		defer release()
		if server.Shutdown(grace) != nil {
			server.Close()
		}
	}()
	err = server.ServeTLS(listener, "", "")
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	logger.Info("shut down")
	return nil
}
