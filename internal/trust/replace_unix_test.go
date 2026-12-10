//go:build !windows

package trust

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"wedecent.com/wedecent/internal/testutil"
)

func TestReplaceStoreFileSynchronizesParentDirectory(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	source := filepath.Join(dir, ".trusted-devices-next")
	destination := filepath.Join(dir, "trusted-devices.json")
	if err := os.WriteFile(source, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	original := syncUnixDirectoryCall
	calls := 0
	syncUnixDirectoryCall = func(fd int) error {
		calls++
		return original(fd)
	}
	t.Cleanup(func() { syncUnixDirectoryCall = original })

	if err := replaceStoreFile(source, destination); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("expected one parent-directory sync, got %d", calls)
	}
}

func TestReplaceStoreFileReportsPublishedWhenDirectorySyncFails(t *testing.T) {
	dir := testutil.PrivateStateDir(t)
	source := filepath.Join(dir, ".trusted-devices-next")
	destination := filepath.Join(dir, "trusted-devices.json")
	if err := os.WriteFile(source, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	original := syncUnixDirectoryCall
	syncUnixDirectoryCall = func(int) error { return unix.EIO }
	t.Cleanup(func() { syncUnixDirectoryCall = original })

	err := replaceStoreFile(source, destination)
	if err == nil {
		t.Fatal("expected directory-sync failure")
	}
	var publicationErr *storePublicationError
	if !errors.As(err, &publicationErr) || publicationErr.state != storePublished {
		t.Fatalf("expected published-state error, got %T %v", err, err)
	}
	got, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != "new" {
		t.Fatalf("published destination does not contain new data: %q", got)
	}
	if _, statErr := os.Stat(source); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("replacement source still exists or cannot be checked: %v", statErr)
	}
}
