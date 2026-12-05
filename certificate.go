package main

import (
	"crypto/tls"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certificateCheckInterval is how often a TLS handshake looks for a renewed
// certificate on disk.
const certificateCheckInterval = time.Minute

// certificateFileName is the file, in -run-dir, that the supervisor
// keeps current with Plex's certificate.
const certificateFileName = "certificate.pem"

// reloadingCertificate serves the key and certificate chain in one PEM file
// and picks up a renewal without a restart. A file that does not load leaves
// the current certificate in use.
type reloadingCertificate struct {
	path   string
	logger *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	current *tls.Certificate
	info    os.FileInfo
	checked time.Time
	failing bool
}

func loadCertificate(path string, logger *slog.Logger) (*reloadingCertificate, error) {
	c := &reloadingCertificate{path: path, logger: logger, now: time.Now}
	if err := c.load(); err != nil {
		return nil, err
	}
	c.checked = c.now()
	return c, nil
}

func (c *reloadingCertificate) load() error {
	file, err := os.Open(c.path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if c.current != nil && isUnchanged(info, c.info) {
		return nil
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return err
	}
	reloaded := c.current != nil
	c.current, c.info = &pair, info
	if reloaded {
		c.logger.Info("certificate reloaded")
	}
	return nil
}

func isUnchanged(info, previous os.FileInfo) bool {
	return os.SameFile(info, previous) && info.Size() == previous.Size() && info.ModTime().Equal(previous.ModTime())
}

func (c *reloadingCertificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := c.now(); now.Sub(c.checked) >= certificateCheckInterval {
		c.checked = now
		err := c.load()
		if err != nil && !c.failing {
			c.logger.Warn("certificate reload failed; keeping the current one", "error", err)
		}
		c.failing = err != nil
	}
	return c.current, nil
}
