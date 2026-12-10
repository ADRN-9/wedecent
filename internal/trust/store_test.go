package trust

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"wedecent.com/wedecent/internal/testutil"
)

func TestStoreCanReplaceExistingFile(t *testing.T) {
	path := filepath.Join(testutil.PrivateStateDir(t), "trusted-devices.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(Peer{ID: "wd_aaaaaaaaaaaaaaaa", Name: "one", Fingerprint: "SHA256:ONE", Endpoint: "tcp://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(Peer{ID: "wd_bbbbbbbbbbbbbbbb", Name: "two", Fingerprint: "SHA256:TWO", Endpoint: "tcp://127.0.0.1:2"}); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.Get("wd_aaaaaaaaaaaaaaaa"); !ok {
		t.Fatal("first peer missing after replacement")
	}
	if _, ok := reopened.Get("wd_bbbbbbbbbbbbbbbb"); !ok {
		t.Fatal("second peer missing after replacement")
	}
}

func TestOpenRejectsSymlink(t *testing.T) {
	if testing.Short() {
		t.Skip("symlink test")
	}
	dir := testutil.PrivateStateDir(t)
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"peers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "trusted-devices.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("expected symlink rejection")
	}
}


func injectStorePublicationError(t *testing.T, state storePublicationState, publish bool) {
	t.Helper()
	original := storeReplaceFileCall
	storeReplaceFileCall = func(source, destination string) error {
		if publish {
			if err := original(source, destination); err != nil {
				return err
			}
		}
		return &storePublicationError{
			state: state,
			err:   errors.New("injected trust-store publication failure"),
		}
	}
	t.Cleanup(func() {
		storeReplaceFileCall = original
	})
}

func TestStorePutKeepsMemoryAlignedAfterPublishedError(t *testing.T) {
	path := filepath.Join(testutil.PrivateStateDir(t), "trusted-devices.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	injectStorePublicationError(t, storePublished, true)

	peer := Peer{
		ID:          "wd_cccccccccccccccc",
		Name:        "published",
		Fingerprint: "SHA256:PUBLISHED",
	}
	if err := store.Put(peer); err == nil {
		t.Fatal("expected injected publication error")
	}
	got, ok := store.Get(peer.ID)
	if !ok || got.Fingerprint != peer.Fingerprint {
		t.Fatalf("published peer is not visible after error: got=%+v ok=%v", got, ok)
	}
}

func TestStorePutReconcilesUnknownPublication(t *testing.T) {
	path := filepath.Join(testutil.PrivateStateDir(t), "trusted-devices.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	peer := Peer{
		ID:          "wd_dddddddddddddddd",
		Name:        "ambiguous",
		Fingerprint: "SHA256:AMBIGUOUS",
	}
	injectStorePublicationError(t, storePublicationUnknown, true)

	if err := store.Put(peer); err == nil {
		t.Fatal("expected injected ambiguous publication error")
	}
	got, ok := store.Get(peer.ID)
	if !ok || got.Fingerprint != peer.Fingerprint {
		t.Fatalf("store did not reconcile to the published file: got=%+v ok=%v", got, ok)
	}
}

func TestStorePutReconcilesUnpublishedAmbiguousError(t *testing.T) {
	path := filepath.Join(testutil.PrivateStateDir(t), "trusted-devices.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	existing := Peer{
		ID:          "wd_eeeeeeeeeeeeeeee",
		Name:        "existing",
		Fingerprint: "SHA256:EXISTING",
	}
	if err := store.Put(existing); err != nil {
		t.Fatal(err)
	}
	injectStorePublicationError(t, storePublicationUnknown, false)

	candidate := Peer{
		ID:          "wd_ffffffffffffffff",
		Name:        "not-published",
		Fingerprint: "SHA256:NOT-PUBLISHED",
	}
	if err := store.Put(candidate); err == nil {
		t.Fatal("expected injected ambiguous publication error")
	}
	if _, ok := store.Get(candidate.ID); ok {
		t.Fatal("unpublished peer remained in the in-memory store")
	}
	if _, ok := store.Get(existing.ID); !ok {
		t.Fatal("existing peer was lost while reconciling an unpublished operation")
	}
}

func TestStoreDeleteReconcilesUnknownPublication(t *testing.T) {
	path := filepath.Join(testutil.PrivateStateDir(t), "trusted-devices.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	peer := Peer{
		ID:          "wd_gggggggggggggggg",
		Name:        "to-delete",
		Fingerprint: "SHA256:DELETE",
	}
	if err := store.Put(peer); err != nil {
		t.Fatal(err)
	}
	injectStorePublicationError(t, storePublicationUnknown, true)

	deleted, err := store.Delete(peer.ID)
	if err == nil || !deleted {
		t.Fatalf("expected a deleted result with a reported publication error: deleted=%v err=%v", deleted, err)
	}
	if _, ok := store.Get(peer.ID); ok {
		t.Fatal("deleted peer remained after publication reconciliation")
	}
}
