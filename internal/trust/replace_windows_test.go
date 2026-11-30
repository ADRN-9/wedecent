//go:build windows

package trust

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestReplaceStoreFilePreservesDestinationWhenReplacementFails(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "trusted-devices.json")
	source := filepath.Join(dir, ".trusted-devices-next")
	if err := os.WriteFile(destination, []byte("old-trust-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("new-trust-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	name, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		t.Fatal(err)
	}
	// Deny delete sharing so ReplaceFileW cannot replace the destination.
	handle, err := windows.CreateFile(
		name,
		windows.GENERIC_READ|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)

	if err := replaceStoreFile(source, destination); err == nil {
		t.Fatal("expected replacement failure while destination is held without delete sharing")
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatalf("old trust store disappeared after failed replacement: %v", err)
	}
	if string(got) != "old-trust-data" {
		t.Fatalf("old trust store changed after failed replacement: %q", got)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("replacement source was unexpectedly lost: %v", err)
	}
}
