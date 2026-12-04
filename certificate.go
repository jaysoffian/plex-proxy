package main

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certificateCheckInterval is how often a TLS handshake looks for a renewed
// certificate on disk.
const certificateCheckInterval = time.Minute

// reloadingCertificate serves the certificate in two files and picks up a
// renewal without a restart. A pair that does not load, such as one caught
// halfway through being replaced, leaves the current certificate in use.
type reloadingCertificate struct {
	certPath, keyPath string
	logger            *slog.Logger
	now               func() time.Time

	mu                sync.Mutex
	current           *tls.Certificate
	certInfo, keyInfo os.FileInfo
	checked           time.Time
	failing           bool
}

func loadCertificate(certPath, keyPath string, logger *slog.Logger) (*reloadingCertificate, error) {
	c := &reloadingCertificate{certPath: certPath, keyPath: keyPath, logger: logger, now: time.Now}
	if err := c.load(); err != nil {
		return nil, err
	}
	c.checked = c.now()
	return c, nil
}

func (c *reloadingCertificate) load() error {
	certInfo, err := os.Stat(c.certPath)
	if err != nil {
		return err
	}
	keyInfo, err := os.Stat(c.keyPath)
	if err != nil {
		return err
	}
	if c.current != nil && unchanged(certInfo, c.certInfo) && unchanged(keyInfo, c.keyInfo) {
		return nil
	}
	pair, err := tls.LoadX509KeyPair(c.certPath, c.keyPath)
	if err != nil {
		return err
	}
	reloaded := c.current != nil
	c.current, c.certInfo, c.keyInfo = &pair, certInfo, keyInfo
	if reloaded {
		c.logger.Info("certificate reloaded")
	}
	return nil
}

func unchanged(info, previous os.FileInfo) bool {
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
