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
	"syscall"
	"time"
)

// errUsage marks a command-line mistake that has already been explained.
var errUsage = errors.New("invalid usage")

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

// Fixed settings. None of these differs between installations.
const (
	// refreshInterval is how often the token list is fetched from plex.tv,
	// and so how long a new device waits and a revoked token keeps working.
	refreshInterval = time.Minute
	// plexHeaderTimeout bounds the wait for Plex to start answering. It is
	// generous because starting a transcode is slow, and it does not limit
	// how long a response then takes.
	plexHeaderTimeout = 2 * time.Minute
	// connectionsPerAddress caps concurrent connections from one address.
	connectionsPerAddress = 64
)

type proxyOptions struct {
	logOnly         bool
	listen          string
	upstream        *url.URL
	cert, key       string
	tokenFile       string
	logDir          string
	headerTimeout   time.Duration
	connectionLimit int
}

func parseUpstream(value string) (*url.URL, error) {
	target, err := url.Parse(value)
	if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil || target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return nil, errors.New("invalid upstream URL")
	}
	return target, nil
}

// plexproxy runs as up to three processes with the same options. The one that
// was started supervises: it writes the token file and the logs, and never
// reads a credential or uses the network. It starts the internet-facing proxy
// (workerVariable), which never holds Plex's server credential, and once a
// minute a short-lived fetcher (fetcherVariable), which reads that credential
// and asks plex.tv for the token list. Started as root, the proxy runs as
// -user and the fetcher as the owner of Preferences.xml.
const (
	workerVariable  = "PLEXPROXY_WORKER"
	fetcherVariable = "PLEXPROXY_FETCHER"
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
	upstream := flags.String("upstream", "http://127.0.0.1:32400", "Plex upstream")
	flags.StringVar(&options.cert, "cert", "fullchain.pem", "TLS certificate")
	flags.StringVar(&options.key, "key", "privkey.pem", "TLS key")
	flags.StringVar(&options.tokenFile, "tokens", defaultTokenFile, "Token cache file, updated once a minute from plex.tv")
	flags.StringVar(&options.logDir, "log-dir", "", "Directory for access.log and error.log (each rotated at 10 MiB, three backups); default stderr")
	flags.BoolVar(&options.logOnly, "log-only", false, "Forward requests without access checks")
	preferences := flags.String("preferences", "Preferences.xml", "Plex preferences file containing the server credential")
	account := flags.String("user", "", "Run proxy process as this user (requires root); default the current user")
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
	options.headerTimeout, options.connectionLimit = plexHeaderTimeout, connectionsPerAddress
	var err error
	if options.upstream, err = parseUpstream(*upstream); err != nil {
		return err
	}
	if os.Getenv(fetcherVariable) != "" {
		tokens, err := fetchTokens(*preferences)
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, formattedTokenHashes(tokens))
		return err
	}
	if os.Getenv(workerVariable) != "" {
		return serveProxy(ctx, options, newAccessLogger(stdout), slog.New(slog.NewTextHandler(stderr, nil)))
	}
	credential, tokenFile, err := proxyAccount(*account)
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
	fetch := func() (tokenSet, error) {
		return fetchFromChild(ctx, func(ctx context.Context) (*exec.Cmd, error) {
			owner, err := fetcherCredential(*preferences)
			if err != nil {
				return nil, err
			}
			fetcher := exec.CommandContext(ctx, executable, args...)
			fetcher.Env = append(os.Environ(), fetcherVariable+"=1")
			fetcher.SysProcAttr = &syscall.SysProcAttr{Credential: owner}
			return fetcher, nil
		})
	}
	export := func() error { return exportTokens(fetch, options.tokenFile, tokenFile) }
	err = supervise(ctx, export, refreshInterval, options.tokenFile, worker, logger)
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

	handler := newProxy(options.upstream, options.headerTimeout, logger)
	if !options.logOnly {
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
		check := func() ([]byte, error) { return checkUpstream(client, options.upstream) }
		identity, err := waitForUpstream(ctx, check, 5*time.Second, logger)
		if ctx.Err() != nil {
			return nil // asked to stop while still waiting for Plex
		}
		if err != nil {
			return err
		}
		handler = newAccessGate(handler, tokens, identity)
	}

	certificate, err := loadCertificate(options.cert, options.key, logger)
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
	err = server.ServeTLS(limitPerAddress(listener, options.connectionLimit), "", "")
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	logger.Info("shut down")
	return nil
}
