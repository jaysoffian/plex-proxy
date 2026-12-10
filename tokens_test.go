package main

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testTokenStore(t *testing.T) *tokenStore {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.txt")
	hashes := tokenSet{sha256.Sum256([]byte("owner-secret")): {class: "owner"}, sha256.Sum256([]byte("shared-secret")): {class: "shared"}}
	if err := writeTokenHashes(path, hashes, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	store, err := openTokenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestTokenReloadAtomicReplacement(t *testing.T) {
	store := testTokenStore(t)
	previous := store.current.Load()
	next := tokenSet{sha256.Sum256([]byte("new-owner")): {class: "owner"}, sha256.Sum256([]byte("new-shared")): {class: "shared"}}
	if err := writeTokenHashes(store.path, next, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	// Same-length content with a restored timestamp must still reload on rename.
	if err := os.Chtimes(store.path, previous.info.ModTime(), previous.info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if changed, err := store.reload(); err != nil || !changed {
		t.Fatalf("reload changed=%t err=%v", changed, err)
	}
	if store.current.Load().hashes[sha256.Sum256([]byte("new-owner"))].class != "owner" {
		t.Fatal("new credential was not published")
	}
	if previous.hashes[sha256.Sum256([]byte("owner-secret"))].class != "owner" {
		t.Fatal("reload mutated the snapshot used by an existing request")
	}
	if changed, err := store.reload(); err != nil || changed {
		t.Fatalf("unchanged file reload=%t err=%v", changed, err)
	}
}

func TestTokenReloadRetainsGoodSnapshotOnFailure(t *testing.T) {
	store := testTokenStore(t)
	previous := store.current.Load()
	if err := os.WriteFile(store.path, []byte("invalid token file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.reload(); err == nil {
		t.Fatal("invalid token file was accepted")
	}
	if store.current.Load() != previous {
		t.Fatal("invalid file replaced the valid snapshot")
	}
	if err := os.Remove(store.path); err != nil {
		t.Fatal(err)
	}
	if _, err := store.reload(); err == nil || store.current.Load() != previous {
		t.Fatal("missing file replaced the valid snapshot")
	}
}

func TestAutomaticTokenReloadWithConcurrentReaders(t *testing.T) {
	store := testTokenStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var workers sync.WaitGroup
	workers.Go(func() {
		store.watch(ctx, 5*time.Millisecond, slog.New(slog.DiscardHandler))
	})
	for range 4 {
		workers.Go(func() {
			for ctx.Err() == nil {
				_ = tokenSetReference(store.current.Load().hashes)
			}
		})
	}
	defer workers.Wait()
	defer cancel()
	digest := sha256.Sum256([]byte("fresh-token"))
	if err := writeTokenHashes(store.path, tokenSet{digest: {class: "shared"}}, fileOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for store.current.Load().hashes[digest].class != "shared" {
		if time.Now().After(deadline) {
			t.Fatal("watcher did not load new token")
		}
		time.Sleep(time.Millisecond)
	}
}
