package testutil

import (
	"os"
	"path/filepath"
	"testing"
)

func PrivateStateDir(t testing.TB) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := securePrivateStateDir(dir); err != nil {
		t.Fatalf("secure private test state directory: %v", err)
	}
	return dir
}
