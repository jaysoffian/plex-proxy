package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCertificateReloadsAfterRenewal(t *testing.T) {
	path := writeTestCertificate(t)
	var logs bytes.Buffer
	certificate, err := loadCertificate(path, testLogger(&logs))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate.now = func() time.Time { return now }
	first, _ := certificate.get(nil)

	replace := func(data []byte) {
		t.Helper()
		if err := replaceFile(path, data, fileOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	replace([]byte("not a certificate"))
	if again, _ := certificate.get(nil); again != first {
		t.Fatal("the file was reread before the check interval")
	}
	for range 2 {
		now = now.Add(certificateCheckInterval)
		if again, err := certificate.get(nil); err != nil || again != first {
			t.Fatalf("an unusable file replaced the working certificate: %v", err)
		}
	}
	if strings.Count(logs.String(), "certificate reload failed") != 1 {
		t.Fatalf("logs: %s", &logs)
	}
	replace(testCertificatePEM(t))
	now = now.Add(certificateCheckInterval)
	renewed, err := certificate.get(nil)
	if err != nil || renewed == first || !strings.Contains(logs.String(), "certificate reloaded") {
		t.Fatalf("renewed certificate was not loaded: %v %s", err, &logs)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCertificate(path, testLogger(&logs)); err == nil {
		t.Fatal("startup accepted a missing certificate")
	}
}
