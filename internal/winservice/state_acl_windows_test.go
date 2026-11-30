//go:build windows

package winservice

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateStateTreeRejectsExternalHardLinkBeforeACLChanges(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "state")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "pairing-secret.sha256")
	alias := filepath.Join(parent, "outside-alias")
	if err := os.WriteFile(inside, []byte("secret-hash"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(inside, alias); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	before, err := os.ReadFile(alias)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateStateTreeNoHardLinks(root); err == nil {
		t.Fatal("expected multiply-linked state file rejection")
	}
	after, err := os.ReadFile(alias)
	if err != nil {
		t.Fatalf("external hard-link alias disappeared after rejected preflight: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("external hard-link alias contents changed: got %q want %q", after, before)
	}
}
