package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCertificateReloadsAfterRenewal(t *testing.T) {
	certPath, keyPath := writeTestCertificate(t)
	var logs bytes.Buffer
	certificate, err := loadCertificate(certPath, keyPath, testLogger(&logs))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate.now = func() time.Time { return now }
	first, _ := certificate.get(nil)

	renewedCert, renewedKey := writeTestCertificate(t)
	replace := func(from, to string) {
		t.Helper()
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		temporary := to + ".new"
		if err := os.WriteFile(temporary, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(temporary, to); err != nil {
			t.Fatal(err)
		}
	}
	// Only the certificate has been replaced: the pair does not match yet.
	replace(renewedCert, certPath)
	if again, _ := certificate.get(nil); again != first {
		t.Fatal("files were reread before the check interval")
	}
	now = now.Add(certificateCheckInterval)
	if again, err := certificate.get(nil); err != nil || again != first {
		t.Fatalf("a mismatched pair replaced the working certificate: %v", err)
	}
	if strings.Count(logs.String(), "certificate reload failed") != 1 {
		t.Fatalf("logs: %s", &logs)
	}
	replace(renewedKey, keyPath)
	now = now.Add(certificateCheckInterval)
	renewed, err := certificate.get(nil)
	if err != nil || renewed == first || !strings.Contains(logs.String(), "certificate reloaded") {
		t.Fatalf("renewed pair was not loaded: %v %s", err, &logs)
	}
	if _, err := loadCertificate(certPath, keyPath+".missing", testLogger(&logs)); err == nil {
		t.Fatal("startup accepted a missing key")
	}
}
