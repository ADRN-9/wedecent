//go:build windows

package trust

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPairingStateDirectoryHasRestrictedACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := RotatePairingSecret(dir); err != nil {
		t.Fatal(err)
	}
	h, err := openSecureStateDir(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := verifyWindowsDirectoryACL(h); err != nil {
		t.Fatalf("state directory ACL verification failed: %v", err)
	}
}

func TestPairingRejectsWindowsReparsePointStateDirectory(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory symlink unavailable: %v", err)
	}
	if _, err := RotatePairingSecret(link); err == nil {
		t.Fatal("expected reparse-point state directory rejection")
	}
}
