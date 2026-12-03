package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLogRotationAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plexproxy.log")
	writer, err := openRotatingLog(path, 8, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []string{"1111\n", "2222\n", "3333\n", "4444\n", "5555\n"} {
		if _, err := writer.Write([]byte(entry)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for suffix, want := range map[string]string{"": "5555\n", ".1": "4444\n", ".2": "3333\n", ".3": "2222\n"} {
		got, err := os.ReadFile(path + suffix)
		if err != nil || string(got) != want {
			t.Errorf("%s: got %q, %v; want %q", suffix, got, err, want)
		}
		info, err := os.Stat(path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0037 != 0 {
			t.Errorf("log permissions too broad: %v", info.Mode())
		}
	}
	if _, err := os.Stat(path + ".4"); !os.IsNotExist(err) {
		t.Fatalf("unexpected fourth backup: %v", err)
	}
}

func TestLogReopenUsesExistingSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plexproxy.log")
	if err := os.WriteFile(path, []byte("existing\n"), 0640); err != nil {
		t.Fatal(err)
	}
	writer, err := openRotatingLog(path, 10, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("next\n")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path + ".1")
	if err != nil || string(got) != "existing\n" {
		t.Fatalf("previous log = %q, %v", got, err)
	}
}

func TestConcurrentLogWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plexproxy.log")
	writer, err := openRotatingLog(path, 128, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	var workers sync.WaitGroup
	for i := range 20 {
		workers.Add(1)
		go func(id int) {
			defer workers.Done()
			for j := range 10 {
				if _, err := fmt.Fprintf(writer, "%d:%d\n", id, j); err != nil {
					t.Error(err)
				}
			}
		}(i)
	}
	workers.Wait()
	files, err := filepath.Glob(path + "*")
	if err != nil {
		t.Fatal(err)
	}
	entries := make(map[string]bool)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for entry := range strings.FieldsSeq(string(data)) {
			if entries[entry] {
				t.Errorf("duplicate entry %q", entry)
			}
			entries[entry] = true
		}
	}
	if len(entries) != 200 {
		t.Fatalf("got %d entries, want 200", len(entries))
	}
}

func TestWorkerPipeRotatesBetweenLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "error.log")
	log, err := openRotatingLog(path, 13, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command("sh", "-c", "printf 'worker1\nworker2\n' >&2")
	cmd.Stderr = log
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(log, "main"); err != nil {
		t.Fatal(err)
	}
	for suffix, want := range map[string]string{"": "worker2\nmain\n", ".1": "worker1\n"} {
		got, err := os.ReadFile(path + suffix)
		if err != nil || string(got) != want {
			t.Errorf("%s got %q, %v, want %q", suffix, got, err, want)
		}
	}
}
